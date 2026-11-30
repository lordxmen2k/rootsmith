"""Forward-secrecy tests.

The channel derives its session keys from an agreement whose key pairs
are generated for the handshake and thrown away when it ends. These
tests hold that property in place, because the difference between "a
later compromise of the identity key does not expose past traffic" and
"a later compromise of the identity key exposes every past session" is
invisible in the code and easy to lose in a refactor.

One test in here asserts a *limitation* rather than a protection: data
at rest is deliberately not forward secret, because rewrapping requires
a long-term key. The channel and the sealed envelope differ in exactly
that respect, and both facts should be checked rather than asserted in
prose.
"""

import base64
import os
import socket
import struct
import threading
import time

import pytest

from rootsmith import canon
from rootsmith import channel as channel_module
from rootsmith.cert import build_root, issue_leaf
from rootsmith.channel import (ChannelConfig, ChannelError, _derive_session,
                              _server_handshake, connect, serve)
from rootsmith.pqc import (ALGORITHMS, Kem, PqcError, SignerSuite,
                           pq_available, x25519_agree)
from rootsmith.sealed import open_data, seal_data

requires_pq = pytest.mark.skipif(not pq_available(),
                                 reason="post-quantum backend not installed")

SUITE = ("ML-DSA-65", "Ed25519")


def _make_domain():
    suite = SignerSuite(SUITE, policy="all")
    root_keys = suite.keygen()
    root = build_root({"common_name": "Test Root"}, suite,
                      {n: k.secret for n, k in root_keys.items()},
                      {n: k.public for n, k in root_keys.items()})
    peers = {}
    for role in ("server", "client"):
        keys = suite.keygen()
        leaf = issue_leaf(root, {"common_name": role}, suite,
                          {n: k.secret for n, k in root_keys.items()},
                          {n: k.public for n, k in keys.items()})
        peers[role] = {"keys": keys, "leaf": leaf}
    return suite, root, peers, root_keys


def _config(suite, root, peer, role):
    return ChannelConfig(
        root=root, certificate=peer["leaf"], suite=suite,
        secrets={n: k.secret for n, k in peer["keys"].items()},
        peer_name=role)


def _free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _one_session(suite, root, peers):
    """Run one handshake and one record, and return both channels."""
    port = _free_port()
    holder = {}

    def handler(channel):
        holder["channel"] = channel
        try:
            data = channel.recv()
            channel.send(b"ack:" + data)
        except Exception:
            pass

    thread = threading.Thread(
        target=lambda: serve("127.0.0.1", port,
                              _config(suite, root, peers["server"], "server"),
                              handler=handler, once=True),
        daemon=True)
    thread.start()
    time.sleep(0.2)
    client = connect("127.0.0.1", port,
                     _config(suite, root, peers["client"], "client"))
    client.send(b"ping")
    assert client.recv() == b"ack:ping"
    thread.join(timeout=5)
    return client, holder["channel"]


@pytest.fixture
def recorder(monkeypatch):
    """Record every frame either peer sends."""
    frames = []
    original = channel_module._Framer.send

    def send(self, payload):
        frames.append(payload)
        return original(self, payload)

    monkeypatch.setattr(channel_module._Framer, "send", send)
    return frames


@requires_pq
def test_the_agreement_keys_are_generated_per_handshake(recorder):
    """The same identity, twice, agrees on different keys each time."""
    suite, root, peers, _ = _make_domain()
    _one_session(suite, root, peers)
    _one_session(suite, root, peers)

    hellos = [f for f in recorder if f.get("type") == "client_hello"]
    assert len(hellos) == 2
    assert hellos[0]["kem_pub"] != hellos[1]["kem_pub"]
    assert hellos[0]["x25519_pub"] != hellos[1]["x25519_pub"]
    # the identity is the same; only the agreement material changes
    assert hellos[0]["cert"] == hellos[1]["cert"]


@requires_pq
def test_two_sessions_do_not_share_a_key():
    suite, root, peers, _ = _make_domain()
    client_a, server_a = _one_session(suite, root, peers)
    client_b, server_b = _one_session(suite, root, peers)

    assert client_a._key_c2s != client_b._key_c2s
    assert client_a._key_s2c != client_b._key_s2c
    # and the two peers of one session agree on it
    assert server_a._key_c2s == client_a._key_c2s
    assert server_a._key_s2c == client_a._key_s2c

    for channel in (client_a, client_b, server_a, server_b):
        channel.close()


@requires_pq
def test_no_long_term_secret_reaches_the_key_agreement(monkeypatch):
    """The shared secret is made of ephemeral material only."""
    captured = {}
    original = channel_module._derive_session

    def spy(config, transcript, shared):
        captured["shared"] = shared
        return original(config, transcript, shared)

    monkeypatch.setattr(channel_module, "_derive_session", spy)

    suite, root, peers, root_keys = _make_domain()
    client, server = _one_session(suite, root, peers)

    shared = captured["shared"]
    # an ML-KEM shared secret and an X25519 shared secret, and nothing else
    assert len(shared) == 64
    for key in list(root_keys.values()):
        assert key.secret not in shared
        assert key.public not in shared
    for peer in peers.values():
        for key in peer["keys"].values():
            assert key.secret not in shared
            assert key.public not in shared

    client.close()
    server.close()


@requires_pq
def test_the_session_key_does_not_depend_on_the_identity_keys():
    """Two different identities, one shared secret, one session key.

    The derivation reads the transcript and the shared secret and
    nothing else. If a long-term key ever became an input, this test
    would fail, because the two configurations below hold different
    identity keys.
    """
    suite, root, peers, _ = _make_domain()
    other_suite, other_root, other_peers, _ = _make_domain()

    shared = os.urandom(64)
    transcript = os.urandom(32)
    first = _config(suite, root, peers["client"], "client")
    second = _config(other_suite, other_root, other_peers["client"], "client")

    assert _derive_session(first, transcript, shared) == \
        _derive_session(second, transcript, shared)
    # and a different agreement gives a different key
    assert _derive_session(first, transcript, shared) != \
        _derive_session(first, transcript, os.urandom(64))


@requires_pq
def test_a_certificate_carries_no_key_agreement_material():
    """There is no long-term agreement key anywhere to be compromised."""
    suite, root, peers, _ = _make_domain()
    certificates = [root, peers["client"]["leaf"], peers["server"]["leaf"]]
    for certificate in certificates:
        assert certificate.public_keys
        for name in certificate.public_keys:
            assert ALGORITHMS[name].kind == "signature"
    assert set(peers["client"]["leaf"].public_keys) == set(SUITE)


@requires_pq
def test_a_low_order_diffie_hellman_key_is_refused():
    """A peer cannot force the classical half of the agreement to zero.

    A low-order public key drives the shared secret to a value the
    peer also knows. The handshake must fail rather than continue with
    a classical half that contributes nothing.
    """
    suite, root, peers, _ = _make_domain()
    left, right = socket.socketpair()
    config = _config(suite, root, peers["server"], "server")
    failure = {}

    def run():
        try:
            _server_handshake(left, config)
        except Exception as exc:
            failure["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    kem_public = Kem("ML-KEM-768").keygen().public
    hello = {
        "type": "client_hello",
        "protocol": channel_module.PROTOCOL,
        "kem_alg": channel_module.KEM_ALG,
        "dh_alg": channel_module.DH_ALG,
        "kem_pub": base64.b64encode(kem_public).decode("ascii"),
        "x25519_pub": base64.b64encode(b"\x00" * 32).decode("ascii"),
        "nonce": base64.b64encode(os.urandom(16)).decode("ascii"),
        "cert": peers["client"]["leaf"].to_dict(),
    }
    body = canon.canonical_bytes(hello)
    right.sendall(struct.pack(">I", len(body)) + body)

    thread.join(timeout=10)
    error = failure.get("error")
    assert isinstance(error, ChannelError), error
    assert "shared secret" in str(error)

    right.close()
    left.close()


@requires_pq
def test_a_degenerate_shared_secret_is_refused_by_the_primitive():
    """The check lives in the primitive, not only in the handshake."""
    with pytest.raises(PqcError):
        x25519_agree(os.urandom(32), b"\x00" * 32)
    with pytest.raises(PqcError):
        x25519_agree(b"not a key", os.urandom(32))


@requires_pq
def test_sealed_data_is_not_forward_secret():
    """The limitation, pinned rather than merely described.

    Data at rest is wrapped to a long-term recipient key. That is what
    makes rewrapping possible without touching the payload, and it is
    why a later compromise of the recipient's ML-KEM private key opens
    everything ever sealed to it: the envelope carries no ephemeral
    material that a captured value would have to match. The channel
    does not have this property. The two are different, and the
    difference is deliberate.
    """
    recipient = Kem("ML-KEM-768").keygen()
    envelope = seal_data(b"patient record", recipient.public)

    assert set(envelope) == {
        "format", "kem_alg", "cipher", "kem_ciphertext", "wrap_nonce",
        "wrapped_key", "nonce", "ciphertext", "aad",
    }
    # the long-term key alone is enough, now or in twenty years
    assert open_data(envelope, recipient.secret) == b"patient record"
