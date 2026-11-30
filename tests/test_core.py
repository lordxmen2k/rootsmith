"""Tests for certificates, intents, the monitor, sealed data and the log."""

import copy
import datetime as dt
import os
import tempfile

import pytest

from rootsmith.agent import Proposer, observe_context, scrub_context
from rootsmith.audit import AuditLog
from rootsmith.cert import build_root, issue_leaf, load_certificate, \
    verify_certificate
from rootsmith.intent import bind_request, sign_intent, verify_intent
from rootsmith.keystore import Keystore
from rootsmith.monitor import Policy, PolicyError
from rootsmith.pqc import Kem, SignerSuite, pq_available
from rootsmith.sealed import open_data, rewrap, seal_data

requires_pq = pytest.mark.skipif(not pq_available(),
                                 reason="post-quantum backend not installed")

SUITE = ("ML-DSA-65", "Ed25519")


@pytest.fixture
def domain():
    suite = SignerSuite(SUITE, policy="all")
    keys = suite.keygen()
    root = build_root({"common_name": "Test Root"}, suite,
                      {n: k.secret for n, k in keys.items()},
                      {n: k.public for n, k in keys.items()})
    leaf_keys = suite.keygen()
    leaf = issue_leaf(root, {"common_name": "leaf"}, suite,
                      {n: k.secret for n, k in keys.items()},
                      {n: k.public for n, k in leaf_keys.items()})
    return {"suite": suite, "root": root, "leaf": leaf,
            "root_keys": keys, "leaf_keys": leaf_keys}


# -- certificates -----------------------------------------------------------

@requires_pq
def test_root_self_verifies(domain):
    assert verify_certificate(domain["root"], issuer=domain["root"]) == []


@requires_pq
def test_leaf_verifies_under_its_root(domain):
    problems = verify_certificate(domain["leaf"], issuer=domain["root"])
    assert problems == []


@requires_pq
def test_a_leaf_does_not_verify_under_the_wrong_root(domain):
    suite = domain["suite"]
    other_keys = suite.keygen()
    other = build_root({"common_name": "Other Root"}, suite,
                        {n: k.secret for n, k in other_keys.items()},
                        {n: k.public for n, k in other_keys.items()})
    problems = verify_certificate(domain["leaf"], issuer=other)
    assert problems
    assert any("issuer serial" in p for p in problems)


@requires_pq
def test_an_expired_certificate_is_rejected(domain):
    past = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)
    future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)
    domain["leaf"].not_before = past.isoformat(timespec="seconds")
    domain["leaf"].not_after = past.isoformat(timespec="seconds")
    problems = verify_certificate(domain["leaf"], issuer=domain["root"],
                                   at=future)
    assert any("expired" in p for p in problems)


@requires_pq
def test_a_tampered_certificate_is_rejected(domain):
    domain["leaf"].subject["common_name"] = "someone else"
    problems = verify_certificate(domain["leaf"], issuer=domain["root"])
    assert any("did not verify" in p for p in problems)


@requires_pq
def test_a_classical_only_certificate_fails_the_pq_requirement(domain):
    suite = SignerSuite(("Ed25519",), policy="all")
    keys = suite.keygen()
    root = build_root({"common_name": "Classical Root"}, suite,
                      {n: k.secret for n, k in keys.items()},
                      {n: k.public for n, k in keys.items()})
    problems = verify_certificate(root, issuer=root, require_pq=True)
    assert any("quantum-resistant" in p for p in problems)


# -- intents ----------------------------------------------------------------

@requires_pq
def test_a_signed_intent_verifies(domain):
    record = Proposer("agent://a", "subject").propose(
        "http:GET", "/patients/42", parameters={"path": "/patients/42"})
    request = b"GET /patients/42 HTTP/1.1\r\n\r\n"
    bind_request(record, request)
    sign_intent(record, domain["suite"],
                {n: k.secret for n, k in domain["leaf_keys"].items()})
    problems = verify_intent(
        record, {n: k.public for n, k in domain["leaf_keys"].items()},
        request_bytes=request)
    assert problems == []


@requires_pq
def test_an_intent_bound_to_different_request_bytes_is_rejected(domain):
    record = Proposer("agent://a", "s").propose("http:GET", "/x")
    bind_request(record, b"GET /x")
    sign_intent(record, domain["suite"],
                {n: k.secret for n, k in domain["leaf_keys"].items()})
    problems = verify_intent(
        record, {n: k.public for n, k in domain["leaf_keys"].items()},
        request_bytes=b"GET /y")
    assert any("request bytes" in p for p in problems)


@requires_pq
def test_a_tampered_intent_is_rejected(domain):
    record = Proposer("agent://a", "s").propose("http:GET", "/x")
    bind_request(record, b"GET /x")
    sign_intent(record, domain["suite"],
                {n: k.secret for n, k in domain["leaf_keys"].items()})
    record.action = "http:DELETE"
    problems = verify_intent(
        record, {n: k.public for n, k in domain["leaf_keys"].items()})
    assert any("did not verify" in p for p in problems)


@requires_pq
def test_an_expired_intent_is_rejected(domain):
    record = Proposer("agent://a", "s").propose("http:GET", "/x", ttl_seconds=1)
    bind_request(record, b"GET /x")
    sign_intent(record, domain["suite"],
                {n: k.secret for n, k in domain["leaf_keys"].items()})
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
    problems = verify_intent(
        record, {n: k.public for n, k in domain["leaf_keys"].items()},
        at=later)
    assert any("expired" in p for p in problems)


# -- the monitor ------------------------------------------------------------

def _policy():
    return Policy.from_dict({
        "grants": [
            {"tool": "http:GET",
             "params": {"path": {"type": "prefix", "value": "/patients/"}}},
        ],
        "untrusted_context": [],
    })


def _request(method="GET", path="/patients/42", **extra):
    request = {"method": method, "path": path}
    request.update(extra)
    return request


def test_the_monitor_allows_a_matching_intent():
    record = Proposer("agent://a", "s").propose(
        "http:GET", "/patients/42", parameters={"path": "/patients/42"})
    decision = _policy().check_intent(record, _request())
    assert decision.allowed


def test_the_monitor_refuses_a_mismatched_action():
    record = Proposer("agent://a", "s").propose(
        "http:DELETE", "/patients/42", parameters={"path": "/patients/42"})
    decision = _policy().check_intent(record, _request())
    assert not decision.allowed
    assert "does not match" in decision.reason


def test_the_monitor_refuses_an_ungranted_tool():
    record = Proposer("agent://a", "s").propose(
        "http:DELETE", "/patients/42", parameters={})
    decision = _policy().check_intent(record, _request(method="DELETE"))
    assert not decision.allowed


def test_the_monitor_refuses_a_path_outside_the_grant():
    record = Proposer("agent://a", "s").propose(
        "http:GET", "/admin/keys", parameters={"path": "/admin/keys"})
    decision = _policy().check_intent(record, _request(path="/admin/keys"))
    assert not decision.allowed


def test_the_monitor_refuses_a_misdescribed_context():
    record = Proposer("agent://a", "s").propose(
        "http:GET", "/patients/42", parameters={"path": "/patients/42"},
        context_segments=["only this"])
    decision = _policy().check_intent(
        record, _request(), observed_context=["this", "and this"])
    assert not decision.allowed
    assert "misdescribes" in decision.reason


def test_the_monitor_refuses_known_untrusted_context():
    policy = _policy()
    tainted = observe_context(["a web page from a stranger"])
    policy.untrusted_context.add(tainted[0])
    record = Proposer("agent://a", "s").propose(
        "http:GET", "/patients/42", parameters={"path": "/patients/42"},
        context_segments=["a web page from a stranger"])
    decision = policy.check_intent(record, _request(),
                                   observed_context=tainted)
    assert not decision.allowed
    assert "untrusted" in decision.reason


def test_a_policy_may_not_widen():
    policy = _policy()
    wider = Policy.from_dict({
        "grants": policy.to_dict()["grants"] + [{"tool": "http:DELETE",
                                                  "params": {}}],
        "untrusted_context": [],
    })
    with pytest.raises(PolicyError):
        policy.narrowed(wider)


def test_a_policy_may_narrow():
    policy = _policy()
    narrower = Policy.from_dict({
        "grants": [{"tool": "http:GET",
                     "params": {"path": {"type": "prefix",
                                         "value": "/patients/42/"}}}],
        "untrusted_context": [],
    })
    assert policy.narrowed(narrower).grants == narrower.grants


def test_a_policy_may_not_remove_a_known_untrusted_digest():
    policy = _policy()
    policy.untrusted_context.add("bad")
    with pytest.raises(PolicyError):
        policy.narrowed(Policy.from_dict({"grants": policy.to_dict()["grants"],
                                          "untrusted_context": []}))


# -- context scrubbing ------------------------------------------------------

def test_the_scrubber_removes_credential_shaped_material():
    text = ("here is a key sk-ABCDEFGHIJKLMNOPQRSTUVWX and a jwt "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk and "
            "AKIAIOSFODNN7EXAMPLE")
    scrubbed = scrub_context(text)
    assert "sk-ABCDEFGHIJKLMNOPQRSTUVWX" not in scrubbed
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
    assert "eyJhbGciOiJIUzI1NiJ9" not in scrubbed


def test_the_scrubber_leaves_ordinary_prose_alone():
    text = "The discharge summary for patient 42 was retrieved at 09:14."
    assert scrub_context(text) == text


# -- sealed data ------------------------------------------------------------

@requires_pq
def test_sealed_data_round_trip():
    kem = Kem("ML-KEM-768")
    keypair = kem.keygen()
    envelope = seal_data(b"patient record", keypair.public, aad=b"rec/42")
    assert open_data(envelope, keypair.secret) == b"patient record"


@requires_pq
def test_sealed_data_fails_with_the_wrong_key():
    kem = Kem("ML-KEM-768")
    a = kem.keygen()
    b = kem.keygen()
    envelope = seal_data(b"patient record", a.public)
    with pytest.raises(Exception):
        open_data(envelope, b.secret)


@requires_pq
def test_a_modified_ciphertext_is_rejected():
    kem = Kem("ML-KEM-768")
    keypair = kem.keygen()
    envelope = seal_data(b"patient record", keypair.public)
    import base64
    raw = bytearray(base64.b64decode(envelope["ciphertext"]))
    raw[0] ^= 0x01
    envelope["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
    with pytest.raises(Exception):
        open_data(envelope, keypair.secret)


@requires_pq
def test_rewrap_leaves_the_payload_untouched():
    kem = Kem("ML-KEM-768")
    old = kem.keygen()
    new = kem.keygen()
    envelope = seal_data(b"patient record", old.public)
    out = rewrap(envelope, old.secret, new.public)
    assert out["ciphertext"] == envelope["ciphertext"]
    assert out["nonce"] == envelope["nonce"]
    assert out["kem_ciphertext"] != envelope["kem_ciphertext"]
    assert open_data(out, new.secret) == b"patient record"


# -- the audit log -----------------------------------------------------------

def test_the_chain_verifies():
    log = AuditLog()
    log.append("one", {"a": 1})
    log.append("two", {"b": 2})
    assert log.verify() == []


def test_tampering_is_detected():
    log = AuditLog()
    log.append("one", {"a": 1})
    log.append("two", {"b": 2})
    log.entries[0].detail["a"] = 99
    problems = log.verify()
    assert problems
    assert any("altered" in p for p in problems)


def test_deletion_from_the_middle_is_detected():
    log = AuditLog()
    for index in range(4):
        log.append("event%d" % index, {"i": index})
    del log.entries[1]
    problems = log.verify()
    assert problems


@requires_pq
def test_the_seal_verifies_and_detects_a_changed_log():
    suite = SignerSuite(("SLH-DSA-SHA2-128s",), policy="all")
    keys = suite.keygen()
    log = AuditLog()
    log.append("one", {"a": 1})
    log.append("two", {"b": 2})
    seal = log.seal(suite, {n: k.secret for n, k in keys.items()})
    publics = {n: k.public for n, k in keys.items()}
    assert AuditLog.verify_seal(seal, log, publics) == []
    log.entries[1].detail["b"] = 3
    problems = AuditLog.verify_seal(seal, log, publics)
    assert problems


@requires_pq
def test_the_seal_covers_the_entry_count():
    """Truncation must not pass."""
    suite = SignerSuite(("SLH-DSA-SHA2-128s",), policy="all")
    keys = suite.keygen()
    log = AuditLog()
    log.append("one", {})
    log.append("two", {})
    seal = log.seal(suite, {n: k.secret for n, k in keys.items()})
    log.entries.pop()
    problems = AuditLog.verify_seal(seal, log,
                                   {n: k.public for n, k in keys.items()})
    assert any("entry_count" in p for p in problems)


# -- the keystore -----------------------------------------------------------

def test_the_keystore_stores_secrets_privately():
    with tempfile.TemporaryDirectory() as tmp:
        keystore = Keystore(os.path.join(tmp, "keys"))
        keystore.put_suite("id", {"ML-DSA-65": b"\x01" * 32},
                           {"ML-DSA-65": b"\x02" * 16})
        path = os.path.join(tmp, "keys", "id__ML-DSA-65.key")
        mode = os.stat(path).st_mode & 0o777
        assert mode == 0o600, "secret file is mode %o" % mode
        assert keystore.secret("id", "ML-DSA-65") == b"\x01" * 32


def test_the_keystore_refuses_an_illegal_key_id():
    with tempfile.TemporaryDirectory() as tmp:
        keystore = Keystore(os.path.join(tmp, "keys"))
        with pytest.raises(Exception):
            keystore.put_suite("../escape", {"ML-DSA-65": b"\x00"}, None)
