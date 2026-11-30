"""HKDF-SHA256 (RFC 5869).

Shared by the channel key schedule and the data-at-rest wrapping, so
that the two use exactly the same construction.
"""

from __future__ import annotations

import hashlib
import hmac

__all__ = ["hkdf"]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Extract-and-expand. ``ikm`` is the input keying material."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]
