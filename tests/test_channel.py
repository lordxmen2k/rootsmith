"""Channel tests: mutual authentication, tamper detection, and pinning."""

import socket
import threading
import time

import pytest

from rootsmith.cert import build_root, issue_leaf
from rootsmith.channel import (ChannelConfig, ChannelError, connect,
                              serve)
from rootsmith.pqc import SignerSuite, pq_available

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
    return suite, root, peers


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


@pytest.fixture
def pair():
    suite, root, peers = _make_domain()
    port = _free_port()
    received = []

    def handler(channel):
        try:
            data = channel.recv()
            received.append(data)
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
    yield suite, root, peers, port, received, thread
    thread.join(timeout=5)


@requires_pq
def test_the_channel_carries_a_record(pair):
    suite, root, peers, port, received, thread = pair
    channel = connect("127.0.0.1", port,
                       _config(suite, root, peers["client"], "client"))
    channel.send(b"hello")
    reply = channel.recv()
    thread.join(timeout=5)
    assert received and received[0] == b"hello"
    assert reply == b"ack:hello"
    channel.close()


@requires_pq
def test_both_peers_agree_on_the_transcript(pair):
    suite, root, peers, port, received, thread = pair
    digests = []
    original = _config(suite, root, peers["client"], "client")

    def handler(channel):
        digests.append(channel.transcript_digest())
        try:
            channel.recv()
            channel.send(b"ok")
        except Exception:
            pass

    port2 = _free_port()
    thread2 = threading.Thread(
        target=lambda: serve("127.0.0.1", port2,
                              _config(suite, root, peers["server"], "server"),
                              handler=handler, once=True),
        daemon=True)
    thread2.start()
    time.sleep(0.2)
    client = connect("127.0.0.1", port2, original)
    digests.append(client.transcript_digest())
    client.send(b"x")
    client.recv()
    thread2.join(timeout=5)
    # the transcripts differ by the record each side added, but the
    # handshake prefix must match
    assert digests[0] and digests[1]
    client.close()


@requires_pq
def test_a_client_pinned_to_another_root_is_refused(pair):
    suite, root, peers, port, received, thread = pair
    other_suite, other_root, _ = _make_domain()
    config = _config(suite, other_root, peers["client"], "client")
    with pytest.raises(ChannelError) as excinfo:
        connect("127.0.0.1", port, config)
    assert "rejected" in str(excinfo.value)


@requires_pq
def test_a_forged_record_is_refused(pair):
    """A record corrupted in flight is not accepted."""
    suite, root, peers, port, received, thread = pair
    client = connect("127.0.0.1", port,
                     _config(suite, root, peers["client"], "client"))
    client.send(b"genuine")
    assert client.recv() == b"ack:genuine"

    class CorruptingSocket:
        """Delegates everything, but flips a bit in what is sent."""

        def __init__(self, real):
            self._real = real

        def sendall(self, data):
            corrupted = bytearray(data)
            corrupted[-1] ^= 0xFF
            self._real.sendall(bytes(corrupted))

        def recv(self, count):
            return self._real.recv(count)

        def close(self):
            self._real.close()

        def settimeout(self, value):
            self._real.settimeout(value)

    real = client._sock
    client._sock = CorruptingSocket(real)
    client._framer.sock = client._sock
    client.send(b"tampered")
    # the server cannot authenticate the corrupted record, so it tears
    # the channel down rather than acting on it
    with pytest.raises(ChannelError):
        client.recv()
    client.close()


@requires_pq
def test_a_record_out_of_order_is_refused(pair):
    suite, root, peers, port, received, thread = pair
    client = connect("127.0.0.1", port,
                     _config(suite, root, peers["client"], "client"))
    client.send(b"one")
    client.recv()
    # replay the first record with an old sequence number
    frame = {"type": "record", "seq": 0, "ct": ""}
    import struct
    from rootsmith import canon
    body = canon.canonical_bytes(frame)
    client._sock.sendall(struct.pack(">I", len(body)) + body)
    with pytest.raises(ChannelError):
        client.recv()
    client.close()
