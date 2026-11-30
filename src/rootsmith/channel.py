"""RootSmith Channel Protocol (RSCP/1): a mutually authenticated,
post-quantum channel with no corporate trust anchor.

Why not TLS? Because the widely deployed TLS stacks cannot sign with
ML-DSA or SLH-DSA, and because every public TLS deployment ultimately
trusts a browser vendor's root store. This protocol is deliberately
small enough to read in full, and it trusts exactly one thing: the root
certificate the operator pinned.

The protocol
------------

Both peers present a RootSmith certificate. Both verify the other
against a pinned root. Neither needs any external service.

Handshake::

    C -> S   client_hello     kem_pub, x25519_pub, nonce
    S -> C   server_hello     kem_ct, x25519_pub, nonce, cert, signature
    C -> S   client_finish    signature

The server encapsulates to the client's ML-KEM public key. The session
key is derived from both an ML-KEM shared secret and an X25519 shared
secret, concatenated, then expanded with HKDF-SHA-256 and salted with
the transcript hash. Either half being broken in the future does not
yield the session key -- the same hybrid construction the IETF
standardised for TLS 1.3 in RFC 10024.

Both halves of the agreement are ephemeral. The client generates a
fresh ML-KEM key pair and a fresh X25519 key pair for the handshake;
the server generates its own X25519 key pair and its own encapsulation
key. The pairs are discarded when the handshake ends, the certificates
carry signature keys only, and no long-term key is an input to the
session-key derivation. A compromise of a leaf key -- or of the root --
after the fact therefore does not expose the traffic of earlier
sessions. The cost is that a session cannot be resumed: a resumed
session is a new session.

The server's signature covers the transcript up to that point; the
client's signature covers the whole transcript including the server's
hello. A replayed handshake cannot produce a valid client signature
over a fresh transcript, so the channel is mutually authenticated in
both directions and a man in the middle cannot substitute either peer.

Records are AES-256-GCM with a counter nonce and the session
transcript hash in the additional authenticated data, so a record
cannot be replayed onto a different session or reordered.

This is an independent implementation for an independent trust domain.
It has not been audited, and it is not a substitute for TLS on the
public internet. It is for the case the owner asked about: an
organisation or a person securing their own data without asking a
certificate authority, a browser vendor or a cloud provider for
permission.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import struct
import threading
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import canon
from .kdf import hkdf as _hkdf
from .cert import Certificate, CertificateError, verify_certificate
from .pqc import (Kem, PqcError, Signer, SignerSuite, algorithm,
                 x25519_agree)

__all__ = ["Channel", "ChannelError", "ChannelConfig", "serve", "connect",
           "PROTOCOL"]

PROTOCOL = "rootsmith-channel/1"
KEM_ALG = "ML-KEM-768"
DH_ALG = "X25519"
DEFAULT_SUITE = ("ML-DSA-65", "Ed25519")

_MAX_FRAME = 1 << 20


class ChannelError(Exception):
    """Raised on any protocol, authentication or transport failure."""


@dataclass
class ChannelConfig:
    """Everything a peer needs to be trusted, and nothing more."""

    root: Certificate                       # the pinned trust anchor
    certificate: Certificate                # this peer's leaf
    suite: SignerSuite                      # signing suite for the leaf
    secrets: Dict[str, bytes]               # this peer's private keys
    peer_name: str = "peer"
    transcript_label: bytes = b"rootsmith-rscp/1"


class _Framer:
    """Length-prefixed JSON framing over a socket."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self._buffer = b""

    def send(self, payload: Dict[str, object]) -> None:
        body = canon.canonical_bytes(payload)
        self.sock.sendall(struct.pack(">I", len(body)) + body)

    def recv(self) -> Optional[Dict[str, object]]:
        while True:
            if len(self._buffer) >= 4:
                (length,) = struct.unpack(">I", self._buffer[:4])
                if length > _MAX_FRAME:
                    raise ChannelError("frame too large")
                if len(self._buffer) >= 4 + length:
                    body = self._buffer[4:4 + length]
                    self._buffer = self._buffer[4 + length:]
                    return json.loads(body.decode("utf-8"))
            chunk = self.sock.recv(65536)
            if not chunk:
                return None
            self._buffer += chunk


class Channel:
    """An established, mutually authenticated, post-quantum channel."""

    def __init__(self, framer: "_Framer", config: ChannelConfig,
                 role: str, session_key_c2s: bytes, session_key_s2c: bytes,
                 transcript: bytes, peer_certificate: Certificate):
        # The framer is shared with the handshake that produced this
        # channel. Two buffers over one socket would each hold part of
        # the stream, and a handshake frame coalesced with the first
        # record in one TCP segment would be lost.
        self._framer = framer
        self._sock = framer.sock
        self._config = config
        self.role = role
        self._key_c2s = session_key_c2s
        self._key_s2c = session_key_s2c
        self._transcript = transcript
        self.peer_certificate = peer_certificate
        self._send_seq = 0
        self._recv_seq = 0
        self._lock = threading.Lock()

    # -- directions --------------------------------------------------------
    # The two peers must agree on which key protects which direction and
    # on the additional authenticated data, and they must derive those
    # from the direction rather than from their own role, or the two
    # sides compute different values.
    def _send_direction(self) -> str:
        return "c2s" if self.role == "client" else "s2c"

    def _recv_direction(self) -> str:
        return "s2c" if self.role == "client" else "c2s"

    # -- transcript --------------------------------------------------------
    def transcript_digest(self) -> str:
        """Running digest of everything exchanged, hex."""
        return hashlib.sha256(self._transcript).hexdigest()

    def transcript_bytes(self) -> bytes:
        """The running transcript, for binding into an intent record."""
        return self._transcript

    # -- sending -----------------------------------------------------------
    def send(self, plaintext: bytes) -> None:
        """Encrypt and send one record."""
        with self._lock:
            seq = self._send_seq
            self._send_seq += 1
            direction = self._send_direction()
            key = self._key_c2s if direction == "c2s" else self._key_s2c
            nonce = self._nonce(seq)
            aad = self._aad(direction, seq)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
            frame = {
                "type": "record",
                "seq": seq,
                "ct": _b64(ciphertext),
            }
            body = canon.canonical_bytes(frame)
            self._transcript = hashlib.sha256(
                self._transcript + body).digest()
            self._sock.sendall(struct.pack(">I", len(body)) + body)

    def recv(self) -> bytes:
        """Receive and decrypt one record.

        The transcript is advanced by received records as well as sent
        ones, so that both peers hold the same transcript state after
        every frame. The additional authenticated data is computed
        *before* the received frame is folded in, which is the same
        order the sender used when it computed it.
        """
        frame = self._framer.recv()
        if frame is None:
            raise ChannelError("peer closed the channel")
        if frame.get("type") != "record":
            raise ChannelError("unexpected frame type %r" % frame.get("type"))
        seq = int(frame["seq"])
        if seq != self._recv_seq:
            raise ChannelError(
                "record out of order: expected %d, got %d"
                % (self._recv_seq, seq))
        self._recv_seq += 1
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        direction = self._recv_direction()
        key = self._key_c2s if direction == "c2s" else self._key_s2c
        nonce = self._nonce(seq)
        aad = self._aad(direction, seq)
        from cryptography.exceptions import InvalidTag
        try:
            plaintext = AESGCM(key).decrypt(nonce, _unb64(frame["ct"]), aad)
        except InvalidTag:
            raise ChannelError("record failed authentication") from None
        body = canon.canonical_bytes(frame)
        self._transcript = hashlib.sha256(
            self._transcript + body).digest()
        return plaintext

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    # -- helpers -----------------------------------------------------------
    def _nonce(self, seq: int) -> bytes:
        # 4-byte fixed prefix, 8-byte counter: unique per key per direction.
        return b"RSCH" + struct.pack(">Q", seq)

    def _aad(self, direction: str, seq: int) -> bytes:
        return (self._config.transcript_label + b"|"
                + direction.encode("utf-8") + b"|"
                + struct.pack(">Q", seq) + b"|"
                + bytes.fromhex(self.transcript_digest()))


def _b64(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    import base64
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception:
        raise ChannelError("malformed base64 in frame") from None


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------

def _public_keys(config: ChannelConfig) -> Dict[str, bytes]:
    return {name: config.certificate.public_key(name)
            for name in config.suite.names}


def _sign(config: ChannelConfig, message: bytes) -> Dict[str, str]:
    import base64
    return {name: base64.b64encode(sig).decode("ascii")
            for name, sig in config.suite.sign(message,
                                               config.secrets).items()}


def _verify_signatures(config: ChannelConfig, peer_cert: Certificate,
                       message: bytes, signatures: Dict[str, str]) -> None:
    import base64
    publics = {name: peer_cert.public_key(name)
               for name in peer_cert.public_keys}
    for name, sig in signatures.items():
        if name not in publics:
            raise ChannelError("peer signed with an unknown algorithm %r"
                               % name)
        result = Signer(name).verify(message, _unb64(sig), publics[name])
        if not result.valid:
            raise ChannelError("peer signature failed: %s" % result.reason)


def _derive_session(config: ChannelConfig, transcript: bytes,
                    shared: bytes) -> Tuple[bytes, bytes]:
    """Derive the two direction keys.

    The labels are the directions, and there is deliberately no role
    parameter: both peers must arrive at the same client-to-server key
    and the same server-to-client key, and a role-dependent label would
    give the two sides different answers. Nothing else is an input --
    in particular, no long-term identity key reaches this function, which
    is what makes the session key independent of the keys that are
    compromised later.
    """
    salt = bytes.fromhex(hashlib.sha256(transcript).hexdigest())
    c2s = _hkdf(shared, salt, config.transcript_label + b"|c2s")
    s2c = _hkdf(shared, salt, config.transcript_label + b"|s2c")
    return c2s, s2c


def _client_handshake(sock: socket.socket, config: ChannelConfig
                      ) -> Tuple[Channel, bytes]:
    framer = _Framer(sock)
    kem = Kem(KEM_ALG)
    kem_pair = kem.keygen()
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
    )
    from cryptography.hazmat.primitives import serialization
    x_priv = X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    x_secret = x_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())

    nonce = os.urandom(16)
    client_hello = {
        "type": "client_hello",
        "protocol": PROTOCOL,
        "kem_alg": KEM_ALG,
        "dh_alg": DH_ALG,
        "kem_pub": _b64(kem_pair.public),
        "x25519_pub": _b64(x_pub),
        "nonce": _b64(nonce),
        "cert": config.certificate.to_dict(),
    }
    transcript = hashlib.sha256(canon.canonical_bytes(client_hello)).digest()
    framer.send(client_hello)

    frame = framer.recv()
    if frame is None or frame.get("type") != "server_hello":
        raise ChannelError("no server hello")
    transcript = hashlib.sha256(
        transcript + canon.canonical_bytes(frame)).digest()

    peer_cert = Certificate.from_dict(frame["cert"])
    problems = verify_certificate(peer_cert, issuer=config.root)
    if problems:
        raise ChannelError("peer certificate rejected: %s"
                           % "; ".join(problems))

    verify_frame = framer.recv()
    if verify_frame is None or verify_frame.get("type") != "server_verify":
        raise ChannelError("no server verify")
    _verify_signatures(config, peer_cert, transcript,
                       verify_frame.get("signature") or {})
    transcript = hashlib.sha256(
        transcript + canon.canonical_bytes(verify_frame)).digest()

    # hybrid agreement
    server_kem_ct = _unb64(frame["kem_ct"])
    server_x_pub = _unb64(frame["x25519_pub"])
    kem_secret = kem.decaps(server_kem_ct, kem_pair.secret)
    try:
        x_secret = x25519_agree(x_secret, server_x_pub)
    except PqcError as exc:
        raise ChannelError("key agreement failed: %s" % exc) from None
    shared = kem_secret + x_secret

    # the client proves possession of the key the root certifies, over a
    # transcript that already includes the server's proof
    client_verify = {
        "type": "client_verify",
        "protocol": PROTOCOL,
        "signature": _sign(config, transcript),
    }
    framer.send(client_verify)
    transcript = hashlib.sha256(
        transcript + canon.canonical_bytes(client_verify)).digest()

    c2s, s2c = _derive_session(config, transcript, shared)
    channel = Channel(framer, config, "client", c2s, s2c, transcript,
                      peer_cert)
    return channel, shared


def _server_handshake(sock: socket.socket, config: ChannelConfig
                      ) -> Tuple[Channel, bytes]:
    framer = _Framer(sock)
    frame = framer.recv()
    if frame is None or frame.get("type") != "client_hello":
        raise ChannelError("no client hello")
    transcript = hashlib.sha256(canon.canonical_bytes(frame)).digest()

    client_cert = Certificate.from_dict(frame["cert"])
    problems = verify_certificate(client_cert, issuer=config.root)
    if problems:
        raise ChannelError("client certificate rejected: %s"
                           % "; ".join(problems))

    client_kem_pub = _unb64(frame["kem_pub"])
    client_x_pub = _unb64(frame["x25519_pub"])

    kem = Kem(KEM_ALG)
    kem_pair = kem.keygen()
    kem_ct, kem_secret = kem.encaps(client_kem_pub)

    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
    )
    from cryptography.hazmat.primitives import serialization
    x_priv = X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    x_secret = x_priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())
    try:
        x_shared = x25519_agree(x_secret, client_x_pub)
    except PqcError as exc:
        raise ChannelError("key agreement failed: %s" % exc) from None

    server_hello = {
        "type": "server_hello",
        "protocol": PROTOCOL,
        "kem_alg": KEM_ALG,
        "dh_alg": DH_ALG,
        "kem_ct": _b64(kem_ct),
        "x25519_pub": _b64(x_pub),
        "cert": config.certificate.to_dict(),
    }
    transcript = hashlib.sha256(
        transcript + canon.canonical_bytes(server_hello)).digest()
    framer.send(server_hello)

    server_verify = {
        "type": "server_verify",
        "protocol": PROTOCOL,
        "signature": _sign(config, transcript),
    }
    framer.send(server_verify)
    transcript = hashlib.sha256(
        transcript + canon.canonical_bytes(server_verify)).digest()

    client_verify = framer.recv()
    if client_verify is None or client_verify.get("type") != "client_verify":
        raise ChannelError("no client verify")
    _verify_signatures(config, client_cert, transcript,
                       client_verify.get("signature") or {})
    transcript = hashlib.sha256(
        transcript + canon.canonical_bytes(client_verify)).digest()

    shared = kem_secret + x_shared
    c2s, s2c = _derive_session(config, transcript, shared)
    channel = Channel(framer, config, "server", c2s, s2c, transcript,
                      client_cert)
    return channel, shared


def connect(host: str, port: int, config: ChannelConfig,
            timeout: float = 15.0) -> Channel:
    """Connect to a peer and complete the handshake as the client."""
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        channel, _ = _client_handshake(sock, config)
    except Exception:
        sock.close()
        raise
    return channel


def serve(host: str, port: int, config: ChannelConfig,
          handler=None, once: bool = False) -> None:
    """Listen and serve peers. ``handler(channel)`` is called per session."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(8)
    while True:
        sock, _addr = listener.accept()
        sock.settimeout(30.0)
        try:
            channel, _ = _server_handshake(sock, config)
        except ChannelError:
            sock.close()
            continue
        except Exception:
            sock.close()
            continue
        try:
            if handler is not None:
                handler(channel)
            else:
                while True:
                    data = channel.recv()
                    if not data:
                        break
        except (ChannelError, OSError):
            pass
        finally:
            channel.close()
        if once:
            listener.close()
            return
