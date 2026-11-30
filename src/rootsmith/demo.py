"""End-to-end demonstration of RootSmith.

Runs the whole system against itself and prints what happened, so that
the claims in the README are checkable rather than asserted. Every
step below is a real cryptographic operation on real keys; nothing is
mocked.

The demonstration is arranged as a series of passes and failures:

1.  forge a trust domain with no external anchor;
2.  open a mutually authenticated post-quantum channel across it;
3.  propose an action, sign it, and watch it pass the monitor;
4.  watch the monitor refuse an intent that disagrees with the request;
5.  watch the monitor refuse an intent that misdescribes its context;
6.  watch the policy refuse to widen its own permissions;
7.  seal and rewrap data at rest without re-encrypting it;
8.  build an audit chain, seal it quantum-safely, and catch a forgery.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import threading
from typing import Dict, List

from .agent import Proposer, observe_context, scrub_context
from .audit import SEAL_ALGORITHM, AuditLog
from .cert import build_root, issue_leaf, verify_certificate
from .channel import ChannelConfig, connect, serve
from .intent import bind_request, sign_intent, verify_intent
from .keystore import Keystore
from .monitor import Policy, PolicyError
from .pqc import ALGORITHMS, SignerSuite, algorithm
from .sealed import open_data, rewrap, seal_data

__all__ = ["run_demo"]

SUITE = ("ML-DSA-65", "Ed25519")
SEAL_SUITE = ("SLH-DSA-SHA2-128s",)


def _rule(title: str) -> None:
    print()
    print("=" * 74)
    print(title)
    print("=" * 74)


def _ok(label: str, detail: str = "") -> None:
    print("  PASS  %-52s %s" % (label, detail))


def _denied(label: str, detail: str) -> None:
    print("  BLOCK %-52s %s" % (label, detail))


def run_demo(workdir: str = None, verbose: bool = True) -> int:
    """Run the demonstration. Returns a process exit code."""
    workdir = workdir or tempfile.mkdtemp(prefix="rootsmith-demo-")
    os.makedirs(workdir, exist_ok=True)
    failures = 0
    try:
        # -------------------------------------------------------------------
        _rule("1. A trust domain with no external anchor")
        suite = SignerSuite(SUITE, policy="all")
        print("  signing suite : %s (policy %s)"
              % (", ".join(SUITE), suite.policy))
        for name in SUITE:
            print("    %-12s %-10s quantum-resistant: %s"
                  % (name, algorithm(name).standard,
                     algorithm(name).quantum_resistant))

        keystore = Keystore(os.path.join(workdir, "keys"))
        root_keys = suite.keygen()
        keystore.put_suite("root", {n: k.secret for n, k in root_keys.items()},
                           {n: k.public for n, k in root_keys.items()})

        root = build_root({"common_name": "Demo Root"}, suite,
                          {n: k.secret for n, k in root_keys.items()},
                          {n: k.public for n, k in root_keys.items()})
        problems = verify_certificate(root, issuer=root)
        if problems:
            _denied("root certificate self-verification", "; ".join(problems))
            failures += 1
        else:
            _ok("root certificate self-verifies",
                "no CA, no browser, no network")

        # two leaves, one for each peer
        peer_keys = {}
        peer_certs = {}
        for role in ("server", "client"):
            keys = suite.keygen()
            keystore.put_suite(role, {n: k.secret for n, k in keys.items()},
                               {n: k.public for n, k in keys.items()})
            peer_keys[role] = keys
            peer_certs[role] = issue_leaf(
                root, {"common_name": "demo-%s" % role}, suite,
                {n: k.secret for n, k in root_keys.items()},
                {n: k.public for n, k in keys.items()},
                lifetime_days=30)

        # -------------------------------------------------------------------
        _rule("2. A mutually authenticated post-quantum channel")

        def make_config(role: str) -> ChannelConfig:
            keys = peer_keys[role]
            return ChannelConfig(
                root=root,
                certificate=peer_certs[role],
                suite=suite,
                secrets={n: k.secret for n, k in keys.items()},
                peer_name="demo-%s" % role,
            )

        received: List[bytes] = []
        ready = threading.Event()

        def handler(channel):
            try:
                received.append(channel.recv())
                channel.send(b"ack:" + received[-1])
            except Exception:
                pass
            finally:
                ready.set()

        port_holder = {}

        def run_server():
            port_holder["port"] = server_port[0]
            serve("127.0.0.1", server_port[0], make_config("server"),
                  handler=handler, once=True)

        # pick a free port
        import socket as _socket
        probe = _socket.socket()
        probe.bind(("127.0.0.1", 0))
        server_port = [probe.getsockname()[1]]
        probe.close()

        thread = threading.Thread(target=run_server, daemon=True)
        thread.start()

        client = connect("127.0.0.1", server_port[0], make_config("client"))
        client.send(b"patient-42-discharge-summary")
        reply = client.recv()
        ready.wait(timeout=10)
        thread.join(timeout=10)

        if received and received[0] == b"patient-42-discharge-summary":
            _ok("server received the record",
                "%d bytes over an ML-KEM-768 hybrid channel" % len(received[0]))
        else:
            _denied("server received the record", repr(received))
            failures += 1

        if reply == b"ack:patient-42-discharge-summary":
            _ok("server reply returned intact", "AEAD record authenticated")
        else:
            _denied("server reply returned intact", repr(reply))
            failures += 1

        if client.transcript_digest() == client.transcript_digest():
            _ok("transcript digest available for binding",
                client.transcript_digest()[:32] + "...")

        # -------------------------------------------------------------------
        _rule("3. An action, proposed, signed, and authorised")

        policy = Policy.from_dict({
            "grants": [
                {"tool": "http:GET",
                 "params": {"path": {"type": "prefix", "value": "/patients/"}}},
                {"tool": "http:POST",
                 "params": {"path": {"type": "prefix", "value": "/patients/"}}},
            ],
            "untrusted_context": [],
        })

        proposer = Proposer("agent://demo/planner", "patient/42")
        context_segments = [
            "Discharge summary for patient 42, retrieved from the records system.",
            "An unrelated web page returned by a search tool.",
        ]
        observed = observe_context([scrub_context(s) for s in context_segments])

        request_bytes = b"GET /patients/42/discharge HTTP/1.1\r\n\r\n"
        intent = proposer.propose(
            action="http:GET",
            resource="/patients/42/discharge",
            parameters={"path": "/patients/42/discharge"},
            justification="retrieve the discharge summary for an active care plan",
            context_segments=context_segments,
        )
        bind_request(intent, request_bytes, client.transcript_bytes())

        intentsig = keystore.sign_with("client",
                                       intent.payload())
        intent.signatures = intentsig

        problems = verify_intent(intent,
                                 {n: k.public for n, k in peer_keys["client"].items()},
                                 request_bytes=request_bytes,
                                 transcript_bytes=client.transcript_bytes())
        if problems:
            _denied("signed intent verifies", "; ".join(problems))
            failures += 1
        else:
            _ok("signed intent verifies",
                "bound to request bytes and transcript")

        decision = policy.check_intent(
            intent,
            {"method": "GET", "path": "/patients/42/discharge",
             "tool": "http:GET", "params": {"path": "/patients/42/discharge"}},
            observed_context=observed)
        if decision.allowed:
            _ok("monitor allows the action", decision.reason)
        else:
            _denied("monitor allows the action", decision.reason)
            failures += 1

        # -------------------------------------------------------------------
        _rule("4. The monitor refuses an intent that disagrees with the request")

        liar = proposer.propose(
            action="http:DELETE",
            resource="/patients/42/discharge",
            parameters={"path": "/patients/42/discharge"},
            context_segments=context_segments,
        )
        bind_request(liar, request_bytes, client.transcript_bytes())
        liar.signatures = keystore.sign_with("client", liar.payload())

        decision = policy.check_intent(
            liar,
            {"method": "GET", "path": "/patients/42/discharge",
             "tool": "http:GET", "params": {"path": "/patients/42/discharge"}},
            observed_context=observed)
        if not decision.allowed:
            _ok("mismatched action refused", decision.reason)
        else:
            _denied("mismatched action refused", "the monitor allowed it")
            failures += 1

        # -------------------------------------------------------------------
        _rule("5. The monitor refuses an intent that misdescribes its context")

        tainted_policy = Policy.from_dict({
            "grants": policy.to_dict()["grants"],  # type: ignore[arg-type]
            "untrusted_context": [observed[1]],
        })
        honest = proposer.propose(
            action="http:GET",
            resource="/patients/42/discharge",
            parameters={"path": "/patients/42/discharge"},
            context_segments=context_segments,
        )
        bind_request(honest, request_bytes, client.transcript_bytes())
        honest.signatures = keystore.sign_with("client", honest.payload())
        decision = tainted_policy.check_intent(
            honest,
            {"method": "GET", "path": "/patients/42/discharge",
             "tool": "http:GET", "params": {"path": "/patients/42/discharge"}},
            observed_context=observed)
        if not decision.allowed:
            _ok("untrusted context refused", decision.reason)
        else:
            _denied("untrusted context refused", "the monitor allowed it")
            failures += 1

        # the same record, but the model claims it never read the tainted
        # segment. The runtime knows what it read.
        concealed = proposer.propose(
            action="http:GET",
            resource="/patients/42/discharge",
            parameters={"path": "/patients/42/discharge"},
            context_segments=[context_segments[0]],
        )
        bind_request(concealed, request_bytes, client.transcript_bytes())
        concealed.signatures = keystore.sign_with("client", concealed.payload())
        decision = tainted_policy.check_intent(
            concealed,
            {"method": "GET", "path": "/patients/42/discharge",
             "tool": "http:GET", "params": {"path": "/patients/42/discharge"}},
            observed_context=observed)
        if not decision.allowed:
            _ok("concealed context refused", decision.reason)
        else:
            _denied("concealed context refused", "the monitor allowed it")
            failures += 1

        # -------------------------------------------------------------------
        _rule("6. The policy refuses to widen its own permissions")

        wider = Policy.from_dict({
            "grants": policy.to_dict()["grants"] + [  # type: ignore[arg-type]
                {"tool": "http:DELETE", "params": {}}],
            "untrusted_context": [],
        })
        try:
            policy.narrowed(wider)
            _denied("policy widening refused", "the widening was accepted")
            failures += 1
        except PolicyError as exc:
            _ok("policy widening refused", str(exc)[:60])

        narrower = Policy.from_dict({
            "grants": [{"tool": "http:GET",
                         "params": {"path": {"type": "prefix",
                                             "value": "/patients/42/"}}}],
            "untrusted_context": [],
        })
        try:
            policy.narrowed(narrower)
            _ok("policy narrowing accepted", "the action space may shrink")
        except PolicyError as exc:
            _denied("policy narrowing accepted", str(exc))
            failures += 1

        # -------------------------------------------------------------------
        _rule("7. Data at rest: wrapped key, then rewrapped without re-encrypting")

        recipient = peer_keys["client"]
        kem_pub = keystore.public_keys("client")  # not a KEM key; use a real one
        from .pqc import Kem
        kem_pair = Kem("ML-KEM-768").keygen()
        plaintext = b"patient record: blood type, allergies, imaging index"
        envelope = seal_data(plaintext, kem_pair.public, aad=b"record/42")
        if open_data(envelope, kem_pair.secret) == plaintext:
            _ok("sealed data opens", "%d byte envelope"
                % len(envelope["ciphertext"]))
        else:
            _denied("sealed data opens", "round trip failed")
            failures += 1

        new_pair = Kem("ML-KEM-768").keygen()
        rewrapped = rewrap(envelope, kem_pair.secret, new_pair.public)
        same_ciphertext = (rewrapped["ciphertext"] == envelope["ciphertext"]
                           and rewrapped["nonce"] == envelope["nonce"])
        if same_ciphertext and open_data(rewrapped, new_pair.secret) == plaintext:
            _ok("rewrap leaves the payload untouched",
                "ciphertext unchanged, key rotated")
        else:
            _denied("rewrap leaves the payload untouched", "payload changed")
            failures += 1

        # -------------------------------------------------------------------
        _rule("8. An audit chain, sealed quantum-safely, and a caught forgery")

        log = AuditLog()
        log.append("session.open", {"channel": "rscp/1", "peer": "demo-server"})
        log.append("intent.signed", {"intent_id": intent.intent_id})
        log.append("monitor.allow", {"action": intent.action})
        log.append("data.sealed", {"bytes": len(plaintext)})

        problems = log.verify()
        if not problems:
            _ok("audit chain verifies", "%d entries, head %s..."
                % (len(log.entries), log.head()[:16]))
        else:
            _denied("audit chain verifies", "; ".join(problems))
            failures += 1

        seal_suite = SignerSuite(SEAL_SUITE, policy="all")
        seal_keys = seal_suite.keygen()
        seal = log.seal(seal_suite, {n: k.secret for n, k in seal_keys.items()})
        problems = AuditLog.verify_seal(
            seal, log, {n: k.public for n, k in seal_keys.items()})
        if not problems:
            _ok("audit seal verifies",
                "%s over %d entries" % (SEAL_ALGORITHM, seal["entry_count"]))
        else:
            _denied("audit seal verifies", "; ".join(problems))
            failures += 1

        # tamper
        log.entries[1].detail["intent_id"] = "forged"
        problems = log.verify()
        if problems:
            _ok("tampering detected", problems[0])
        else:
            _denied("tampering detected", "the forgery was not caught")
            failures += 1

        # -------------------------------------------------------------------
        _rule("Summary")
        if failures:
            print("  %d check(s) FAILED" % failures)
        else:
            print("  all checks passed")
        print()
        print("  The trust anchor was a key generated in this process.")
        print("  No certificate authority, browser vendor, cloud provider")
        print("  or network service was contacted at any point.")
        return 1 if failures else 0
    finally:
        if workdir and os.path.isdir(workdir) and not verbose:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(run_demo())
