"""Deterministic canonical serialisation.

Two independent processes must agree, byte for byte, on what was signed.
That means the encoding of a structured document cannot depend on
insertion order, on the platform's float formatting, or on anything the
signer chooses.

This module implements a strict subset of RFC 8785 (JSON Canonicalization
Scheme):

* object keys are sorted by their UTF-16 code-unit sequence;
* no insignificant whitespace is emitted;
* strings use minimal escaping, with control characters written as
  ``\\u00xx``;
* integers are emitted without a sign for zero and without a fractional
  part.

Floating-point numbers are **rejected**, not normalised. RFC 8785
specifies a particular shortest-round-trip representation for doubles,
and that representation is a well-known source of cross-implementation
disagreement. A security protocol does not need them: every quantity in
RootSmith that could be fractional is carried as an integer count or as
a string. Rejecting them here means a signature can never be disputed
over the encoding of a float.

The output is UTF-8 bytes. :func:`digest` returns the SHA-256 of those
bytes, which is what every hash chain and every signed payload uses.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

__all__ = ["canonicalize", "canonical_bytes", "digest", "CanonicalizationError"]


class CanonicalizationError(ValueError):
    """Raised when a document cannot be canonicalised unambiguously."""


_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _escape_string(value: str) -> str:
    out = ['"']
    for ch in value:
        esc = _ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ch < " " or ch == "\x7f":
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _sort_key(key: str) -> bytes:
    # RFC 8785 sorts by UTF-16 code units. For the ASCII and Latin-1
    # range this equals code-point order, but a surrogate pair sorts
    # differently, so the conversion is explicit.
    return key.encode("utf-16-be", errors="surrogatepass")


def _write(value: Any, out: list) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, float):
        raise CanonicalizationError(
            "floating-point values are rejected: their canonical "
            "representation is not portable enough to sign over. Use an "
            "integer count or a string."
        )
    elif isinstance(value, str):
        out.append(_escape_string(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _write(item, out)
        out.append("]")
    elif isinstance(value, dict):
        out.append("{")
        first = True
        for key in sorted(value.keys(), key=_sort_key):
            if not isinstance(key, str):
                raise CanonicalizationError(
                    "object keys must be strings, got %r" % type(key).__name__)
            if not first:
                out.append(",")
            first = False
            out.append(_escape_string(key))
            out.append(":")
            _write(value[key], out)
        out.append("}")
    else:
        raise CanonicalizationError(
            "cannot canonicalise a %s" % type(value).__name__)


def canonicalize(value: Any) -> str:
    """Return the canonical JSON text of ``value``."""
    out: list = []
    _write(value, out)
    return "".join(out)


def canonical_bytes(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes of ``value``."""
    return canonicalize(value).encode("utf-8")


def digest(value: Any) -> bytes:
    """Return the SHA-256 digest of the canonical bytes of ``value``."""
    return hashlib.sha256(canonical_bytes(value)).digest()


def pretty(value: Any) -> str:
    """Human-readable JSON, for display only. Never sign over this."""
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)
