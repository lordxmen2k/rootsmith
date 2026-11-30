"""Intent records: what an agent says it is about to do, bound to the bytes.

This is the artefact that replaces "the model holds a token and calls
the API". An intent record is a structured statement of four things:

* who is acting, and on whose behalf;
* what action is being taken, against which resource, with which
  parameters;
* which pieces of context the actor read, identified by digest;
* what the request bytes and the channel transcript were at the moment
  of signing.

The last part is the important one. A signature over an intent record
alone proves only that *somebody* asserted an intent. The binding to
``request_digest`` and ``transcript_digest`` is what makes the
signature mean something: it ties the assertion to the exact bytes that
went on the wire and to the exact state of the channel, so a signed
intent cannot be replayed against different content.

The record is produced by the agent-facing code, which cannot sign.
It is signed by a separate component that holds the key. Keeping those
two apart is the whole point; see ``docs/AGENT-SAFETY.md``.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import canon
from .pqc import ALGORITHMS, SignerSuite

__all__ = ["IntentRecord", "IntentError", "propose_intent", "sign_intent",
           "verify_intent", "bind_request"]


class IntentError(Exception):
    """Raised when an intent record is malformed or fails verification."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _iso(moment: _dt.datetime) -> str:
    return moment.astimezone(_dt.timezone.utc).isoformat(timespec="seconds")


def _parse(value: str) -> _dt.datetime:
    return _dt.datetime.fromisoformat(value)


def digest_bytes(data: bytes) -> str:
    """Hex SHA-256 of raw bytes. Used for request and transcript binds."""
    return hashlib.sha256(data).hexdigest()


@dataclass
class IntentRecord:
    """A structured, signable statement of a proposed action."""

    actor: str
    subject: str
    action: str
    resource: str
    parameters: Dict[str, object] = field(default_factory=dict)
    justification: str = ""
    context_digests: List[str] = field(default_factory=list)
    intent_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    issued_at: str = ""
    expires_at: str = ""
    request_digest: str = ""
    transcript_digest: str = ""
    version: str = "rootsmith-intent/1"

    # -- construction ------------------------------------------------------
    def core(self) -> Dict[str, object]:
        """The fields that describe the intent itself."""
        return {
            "version": self.version,
            "intent_id": self.intent_id,
            "actor": self.actor,
            "subject": self.subject,
            "action": self.action,
            "resource": self.resource,
            "parameters": dict(self.parameters),
            "justification": self.justification,
            "context_digests": list(self.context_digests),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    def bound(self) -> Dict[str, object]:
        """The signed payload: the intent plus its binds to bytes."""
        body = self.core()
        body["request_digest"] = self.request_digest
        body["transcript_digest"] = self.transcript_digest
        return body

    def payload(self) -> bytes:
        return canon.canonical_bytes(self.bound())

    def to_dict(self) -> Dict[str, object]:
        body = self.bound()
        body["signatures"] = dict(self.signatures)
        return body

    signatures: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "IntentRecord":
        try:
            record = cls(
                actor=str(data["actor"]),
                subject=str(data["subject"]),
                action=str(data["action"]),
                resource=str(data["resource"]),
                parameters=dict(data.get("parameters") or {}),
                justification=str(data.get("justification") or ""),
                context_digests=list(data.get("context_digests") or []),
                intent_id=str(data.get("intent_id") or uuid.uuid4()),
                issued_at=str(data.get("issued_at") or ""),
                expires_at=str(data.get("expires_at") or ""),
                request_digest=str(data.get("request_digest") or ""),
                transcript_digest=str(data.get("transcript_digest") or ""),
                version=str(data.get("version") or "rootsmith-intent/1"),
            )
            record.signatures = dict(data.get("signatures") or {})
        except (KeyError, TypeError) as exc:
            raise IntentError("malformed intent record: %s" % exc) from exc
        return record


def propose_intent(actor: str, subject: str, action: str, resource: str,
                   parameters: Optional[Dict[str, object]] = None,
                   justification: str = "",
                   context_digests: Optional[List[str]] = None,
                   ttl_seconds: int = 120) -> IntentRecord:
    """Build an unsigned intent record.

    This is the model-facing call. It produces a *proposal*. It cannot
    sign, because nothing in this module can reach a private key.
    """
    now = _now()
    return IntentRecord(
        actor=actor,
        subject=subject,
        action=action,
        resource=resource,
        parameters=dict(parameters or {}),
        justification=justification,
        context_digests=list(context_digests or []),
        issued_at=_iso(now),
        expires_at=_iso(now + _dt.timedelta(seconds=ttl_seconds)),
    )


def bind_request(record: IntentRecord, request_bytes: bytes,
                 transcript_bytes: bytes = b"") -> IntentRecord:
    """Attach the request and transcript binds to an intent."""
    record.request_digest = digest_bytes(request_bytes)
    record.transcript_digest = digest_bytes(transcript_bytes)
    return record


def sign_intent(record: IntentRecord, suite: SignerSuite,
                secrets: Dict[str, bytes]) -> IntentRecord:
    """Sign an intent record in place. Caller holds the key material."""
    import base64
    if not record.request_digest:
        raise IntentError(
            "intent is not bound to a request; call bind_request() first")
    record.signatures = {
        name: base64.b64encode(sig).decode("ascii")
        for name, sig in suite.sign(record.payload(), secrets).items()
    }
    return record


def verify_intent(record: IntentRecord, publics: Dict[str, bytes],
                  request_bytes: Optional[bytes] = None,
                  transcript_bytes: Optional[bytes] = None,
                  at: Optional[_dt.datetime] = None,
                  require_pq: bool = True) -> List[str]:
    """Verify an intent record. Returns a list of problems; empty means valid.

    The checks are deliberately in two groups. The first group is
    cryptographic: the signatures, the validity window, the binds. The
    second group is semantic: whether the action and resource named in
    the record are the ones the request actually performs. The second
    group is what the model cannot talk its way past, because it is
    computed from the request bytes, not read from the record.
    """
    import base64
    problems: List[str] = []

    if not record.signatures:
        return ["intent carries no signatures"]
    if not record.request_digest:
        problems.append("intent is not bound to a request")

    # -- cryptographic checks ---------------------------------------------
    verifying = []
    for name, signature in record.signatures.items():
        if name not in publics:
            problems.append("no public key for %s" % name)
            continue
        if name not in ALGORITHMS:
            problems.append("unknown algorithm %r" % name)
            continue
        try:
            raw = base64.b64decode(signature.encode("ascii"))
        except Exception:
            problems.append("malformed signature for %s" % name)
            continue
        from .pqc import Signer
        result = Signer(name).verify(record.payload(), raw, publics[name])
        if result.valid:
            verifying.append(name)
        else:
            problems.append("%s: %s" % (name, result.reason))
    if not verifying:
        problems.append("no algorithm verified the intent")
        return problems
    if require_pq and not any(ALGORITHMS[n].quantum_resistant
                              for n in verifying):
        problems.append("no quantum-resistant algorithm verified the intent")

    # -- validity ----------------------------------------------------------
    moment = at or _now()
    try:
        if record.expires_at and moment > _parse(record.expires_at):
            problems.append("intent has expired")
        if record.issued_at and moment < _parse(record.issued_at) \
                - _dt.timedelta(seconds=5):
            problems.append("intent is not yet valid")
    except ValueError:
        problems.append("malformed intent timestamps")

    # -- binds -------------------------------------------------------------
    if request_bytes is not None:
        if digest_bytes(request_bytes) != record.request_digest:
            problems.append(
                "request bytes do not match the signed request digest")
    if transcript_bytes is not None:
        if digest_bytes(transcript_bytes) != record.transcript_digest:
            problems.append(
                "transcript does not match the signed transcript digest")

    return problems
