"""Cryptographic primitive and serialisation tests."""

import os

import pytest

from rootsmith import canon
from rootsmith.pqc import (ALGORITHMS, Kem, PqcUnavailable, Signer,
                            SignerSuite, algorithm, pq_available,
                            require_pq, x25519_agree)

requires_pq = pytest.mark.skipif(not pq_available(),
                                 reason="post-quantum backend not installed")


# -- canonicalisation -------------------------------------------------------

def test_keys_are_sorted_independently_of_insertion_order():
    a = {"b": 1, "a": 2, "c": 3}
    b = {"c": 3, "a": 2, "b": 1}
    assert canon.canonicalize(a) == canon.canonicalize(b)
    assert canon.canonicalize(a) == '{"a":2,"b":1,"c":3}'


def test_floats_are_rejected_rather_than_normalised():
    with pytest.raises(canon.CanonicalizationError):
        canon.canonicalize({"x": 1.5})


def test_booleans_are_not_confused_with_integers():
    assert canon.canonicalize({"x": True}) == '{"x":true}'
    assert canon.canonicalize({"x": 1}) == '{"x":1}'


def test_control_characters_are_escaped():
    assert canon.canonicalize("a\nb") == '"a\\nbb"'.replace("bb", "b")
    assert "\\u0001" in canon.canonicalize("\x01")


def test_digest_is_stable_across_calls():
    value = {"z": [1, 2, {"k": "v"}], "a": None}
    assert canon.digest(value) == canon.digest(dict(reversed(list(value.items()))))


def test_nested_structures_are_ordered():
    value = {"b": {"z": 1, "a": 2}, "a": [{"y": 1, "x": 2}]}
    assert canon.canonicalize(value) == \
        '{"a":[{"x":2,"y":1}],"b":{"a":2,"z":1}}'


# -- primitives -------------------------------------------------------------

@requires_pq
def test_ml_kem_round_trip():
    kem = Kem("ML-KEM-768")
    keypair = kem.keygen()
    ciphertext, shared = kem.encaps(keypair.public)
    assert len(ciphertext) == 1088
    assert len(shared) == 32
    assert kem.decaps(ciphertext, keypair.secret) == shared


@requires_pq
def test_ml_kem_decapsulation_of_the_wrong_ciphertext_differs():
    kem = Kem("ML-KEM-768")
    keypair = kem.keygen()
    ciphertext, shared = kem.encaps(keypair.public)
    other = kem.decaps(b"\x00" * 1088, keypair.secret)
    assert other != shared


@requires_pq
def test_ml_dsa_round_trip_and_tamper_detection():
    signer = Signer("ML-DSA-65")
    keypair = signer.keygen()
    signature = signer.sign(b"message", keypair.secret)
    assert len(signature) == 3309
    assert signer.verify(b"message", signature, keypair.public).valid
    assert not signer.verify(b"messagf", signature, keypair.public).valid


@requires_pq
def test_slh_dsa_round_trip_and_tamper_detection():
    signer = Signer("SLH-DSA-SHA2-128s")
    keypair = signer.keygen()
    signature = signer.sign(b"message", keypair.secret)
    assert len(signature) == 7856
    assert signer.verify(b"message", signature, keypair.public).valid
    assert not signer.verify(b"messagf", signature, keypair.public).valid


@requires_pq
def test_composite_requires_every_component():
    suite = SignerSuite(("ML-DSA-65", "Ed25519"), policy="all")
    keys = suite.keygen()
    message = b"payload"
    signatures = suite.sign(message, {n: k.secret for n, k in keys.items()})
    publics = {n: k.public for n, k in keys.items()}
    assert suite.verify(message, signatures, publics).valid
    broken = dict(signatures)
    broken["Ed25519"] = broken["ML-DSA-65"]
    assert not suite.verify(message, broken, publics).valid


def test_an_any_policy_refuses_a_classical_only_suite():
    """A classical member in an 'any' set is forgeable by a quantum
    adversary, so the suite is refused rather than quietly accepted."""
    with pytest.raises(ValueError):
        SignerSuite(("Ed25519",), policy="any")


@requires_pq
def test_ml_dsa_alone_is_accepted_in_an_any_policy():
    suite = SignerSuite(("ML-DSA-65",), policy="any")
    assert suite.describe()["quantum_resistant"] is True


def test_the_registry_records_which_algorithms_are_quantum_resistant():
    assert algorithm("ML-DSA-65").quantum_resistant is True
    assert algorithm("SLH-DSA-SHA2-128s").quantum_resistant is True
    assert algorithm("Ed25519").quantum_resistant is False


def test_missing_pq_backend_fails_loudly(monkeypatch):
    """No silent downgrade: the requirement raises."""
    import rootsmith.pqc as pqc
    monkeypatch.setattr(pqc, "pq_available", lambda: False)
    with pytest.raises(PqcUnavailable) as excinfo:
        pqc.require_pq("the demo")
    assert "pqcrypto" in str(excinfo.value)
    assert "will not fall back" in str(excinfo.value)


@requires_pq
def test_the_kem_refuses_a_non_kem_algorithm():
    with pytest.raises(ValueError):
        Kem("Ed25519")
