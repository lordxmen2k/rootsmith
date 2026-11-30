"""Data at rest: a wrapped data key, and rewrapping without re-encrypting.

The shape of the problem is that a stored file is protected by a key
that has to live somewhere, and the key that protects the file is
usually the key that a compromise finds. So: three keys, not one.

A random AES-256 data key encrypts the payload. That data key is
itself wrapped under a key-encryption key derived from an ML-KEM-768
shared secret, so only the holder of the recipient's ML-KEM private
key can unwrap it. What is stored on disk is the ML-KEM
encapsulation, the wrapped data key, and the payload ciphertext. The
data key exists only in memory while the payload is being read or
written.

Why the extra layer? Because a KEM cannot encrypt an existing secret.
ML-KEM encapsulation produces a fresh random shared secret; it is not
a public-key encryption scheme. To wrap a data key that must survive
a re-wrap, the data key has to be encrypted under a symmetric key
derived from the KEM shared secret. That is what the middle layer is
for, and it is what makes rewrapping possible.

The operational payoff is rewrapping. When the wrapping key has to
change -- a recipient leaves, a policy changes, a migration to a
different post-quantum algorithm happens -- the payload does not have to
be decrypted and re-encrypted. The old wrapper is opened once, the
data key is re-wrapped under a new KEM shared secret, and the payload
ciphertext is written back byte for byte. For a large archive that is
the difference between minutes and days.

The same construction is what puts post-quantum protection on data at
rest without inventing a new symmetric cipher: AES-256 with a 256-bit
key is not weakened in any practical way by a quantum adversary,
because Grover's algorithm turns an n-bit key search into an
approximately n/2-bit search and 128 bits of effective security is
still out of reach.
"""

from __future__ import annotations

import base64
import os
from typing import Dict

from .kdf import hkdf
from .pqc import Kem

__all__ = ["seal_data", "open_data", "rewrap", "SealedError", "KEM_ALG",
           "CIPHER_ALG", "WRAP_INFO"]

KEM_ALG = "ML-KEM-768"
CIPHER_ALG = "AES-256-GCM"
WRAP_INFO = b"rootsmith-wrap/1"
DATA_KEY_BYTES = 32


class SealedError(Exception):
    """Raised when an envelope is malformed or cannot be opened."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"))
    except Exception:
        raise SealedError("malformed base64 in envelope") from None


def _kek(shared: bytes, aad: bytes) -> bytes:
    """The key-encryption key, derived from the KEM shared secret."""
    return hkdf(shared, salt=aad or b"\x00" * 32, info=WRAP_INFO,
                length=32)


def seal_data(plaintext: bytes, recipient_kem_public: bytes,
              aad: bytes = b"", kem_alg: str = KEM_ALG) -> Dict[str, object]:
    """Encrypt ``plaintext`` under a fresh data key, wrapped to the recipient.

    Returns an envelope dictionary suitable for JSON storage.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    kem = Kem(kem_alg)
    data_key = os.urandom(DATA_KEY_BYTES)
    kem_ct, shared = kem.encaps(bytes(recipient_kem_public))
    kek = _kek(shared, bytes(aad))

    wrap_nonce = os.urandom(12)
    wrapped_key = AESGCM(kek).encrypt(wrap_nonce, data_key, bytes(aad))

    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, bytes(plaintext), bytes(aad))
    return {
        "format": "rootsmith-sealed/2",
        "kem_alg": kem_alg,
        "cipher": CIPHER_ALG,
        "kem_ciphertext": _b64(kem_ct),
        "wrap_nonce": _b64(wrap_nonce),
        "wrapped_key": _b64(wrapped_key),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
        "aad": _b64(bytes(aad)),
    }


def open_data(envelope: Dict[str, object],
              recipient_kem_secret: bytes) -> bytes:
    """Decrypt an envelope using the recipient's ML-KEM secret key."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        kem_alg = str(envelope["kem_alg"])
        kem_ct = _unb64(str(envelope["kem_ciphertext"]))
        wrap_nonce = _unb64(str(envelope["wrap_nonce"]))
        wrapped_key = _unb64(str(envelope["wrapped_key"]))
        nonce = _unb64(str(envelope["nonce"]))
        ciphertext = _unb64(str(envelope["ciphertext"]))
        aad = _unb64(str(envelope.get("aad") or ""))
    except KeyError as exc:
        raise SealedError("malformed envelope: missing %s" % exc) from None

    kem = Kem(kem_alg)
    shared = kem.decaps(kem_ct, bytes(recipient_kem_secret))
    kek = _kek(shared, aad)
    try:
        data_key = AESGCM(kek).decrypt(wrap_nonce, wrapped_key, aad)
    except Exception:
        raise SealedError(
            "the data key could not be unwrapped: wrong key, or the "
            "envelope has been modified") from None
    try:
        return AESGCM(data_key).decrypt(nonce, ciphertext, aad)
    except Exception:
        raise SealedError(
            "decryption failed: wrong key, or the envelope has been "
            "modified") from None


def rewrap(envelope: Dict[str, object], old_kem_secret: bytes,
           new_recipient_kem_public: bytes,
           new_kem_alg: str = KEM_ALG) -> Dict[str, object]:
    """Re-wrap the data key under a new public key.

    The payload ciphertext and nonce are not touched. This is the
    operation that makes key rotation cheap for a large archive.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    old_kem_alg = str(envelope["kem_alg"])
    aad = _unb64(str(envelope.get("aad") or ""))
    kem = Kem(old_kem_alg)
    shared = kem.decaps(_unb64(str(envelope["kem_ciphertext"])),
                         bytes(old_kem_secret))
    kek = _kek(shared, aad)
    try:
        data_key = AESGCM(kek).decrypt(_unb64(str(envelope["wrap_nonce"])),
                                       _unb64(str(envelope["wrapped_key"])),
                                       aad)
    except Exception:
        raise SealedError(
            "the data key could not be unwrapped: wrong key, or the "
            "envelope has been modified") from None

    new_kem = Kem(new_kem_alg)
    new_ct, new_shared = new_kem.encaps(bytes(new_recipient_kem_public))
    new_kek = _kek(new_shared, aad)
    new_wrap_nonce = os.urandom(12)
    new_wrapped_key = AESGCM(new_kek).encrypt(new_wrap_nonce, data_key, aad)

    out = dict(envelope)
    out["kem_alg"] = new_kem_alg
    out["kem_ciphertext"] = _b64(new_ct)
    out["wrap_nonce"] = _b64(new_wrap_nonce)
    out["wrapped_key"] = _b64(new_wrapped_key)
    return out
