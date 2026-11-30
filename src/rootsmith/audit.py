"""Audit log: a hash chain, a Merkle root, and a quantum-resistant seal.

Three separate jobs, three separate mechanisms:

**The chain.** Each entry commits to the hash of the entry before it.
Altering an entry in the middle changes that entry's hash, which
changes the next entry's commitment, and so on to the head. Removal of a
whole suffix is detectable because the head no longer matches.

**The root.** A Merkle root over the entry hashes commits to the
entire history in a single 32-byte value. That is what makes the log
publishable: a witness proves one entry was in the log without
disclosing the rest.

**The seal.** The root is signed with SLH-DSA, the hash-based
post-quantum signature. This is the part that must survive a future
quantum adversary. An Ed25519 seal would prove nothing in twenty
years, because an adversary with a cryptographically relevant quantum
computer could produce a valid Ed25519 signature over a root of their
own choosing and backdate it. SLH-DSA's security reduces to hash
preimage resistance, which quantum search does not break.

The seal deliberately carries the entry count as well as the root. A
root alone cannot distinguish "the log has grown" from "the log was
replaced with a different history that ends in the same root", and the
count makes truncation visible.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import canon
from .pqc import SignerSuite

__all__ = ["AuditLog", "AuditEntry", "AuditError", "SEAL_ALGORITHM"]

SEAL_ALGORITHM = "SLH-DSA-SHA2-128s"


class AuditError(Exception):
    """Raised when the chain does not verify or a seal does not check."""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


@dataclass
class AuditEntry:
    """One entry in the chain."""

    sequence: int
    timestamp: str
    event: str
    detail: Dict[str, object]
    previous_hash: str
    entry_hash: str = ""
    signatures: Dict[str, str] = field(default_factory=dict)

    def body(self) -> Dict[str, object]:
        return {
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "event": self.event,
            "detail": dict(self.detail),
            "previous_hash": self.previous_hash,
        }

    def to_dict(self) -> Dict[str, object]:
        body = self.body()
        body["entry_hash"] = self.entry_hash
        body["signatures"] = dict(self.signatures)
        return body

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "AuditEntry":
        try:
            entry = cls(
                sequence=int(data["sequence"]),
                timestamp=str(data["timestamp"]),
                event=str(data["event"]),
                detail=dict(data.get("detail") or {}),
                previous_hash=str(data["previous_hash"]),
                entry_hash=str(data.get("entry_hash") or ""),
            )
            entry.signatures = dict(data.get("signatures") or {})
        except (KeyError, TypeError, ValueError) as exc:
            raise AuditError("malformed audit entry: %s" % exc) from exc
        return entry


class AuditLog:
    """An append-only, hash-chained log."""

    GENESIS = "0" * 64

    def __init__(self, entries: Optional[List[AuditEntry]] = None):
        self.entries: List[AuditEntry] = list(entries or [])

    # -- appending ---------------------------------------------------------
    def append(self, event: str, detail: Optional[Dict[str, object]] = None,
               signer: Optional[SignerSuite] = None,
               secrets: Optional[Dict[str, bytes]] = None) -> AuditEntry:
        """Append an entry, chaining it to the previous one."""
        previous = self.entries[-1].entry_hash if self.entries else self.GENESIS
        entry = AuditEntry(
            sequence=len(self.entries),
            timestamp=_now(),
            event=event,
            detail=dict(detail or {}),
            previous_hash=previous,
        )
        entry.entry_hash = hashlib.sha256(
            canon.canonical_bytes(entry.body())).hexdigest()
        if signer is not None and secrets is not None:
            import base64
            entry.signatures = {
                name: base64.b64encode(sig).decode("ascii")
                for name, sig in signer.sign(entry.entry_hash.encode("ascii"),
                                           secrets).items()
            }
        self.entries.append(entry)
        return entry

    # -- verification ------------------------------------------------------
    def verify(self) -> List[str]:
        """Check the chain. Returns a list of problems; empty means intact."""
        problems: List[str] = []
        previous = self.GENESIS
        for index, entry in enumerate(self.entries):
            if entry.sequence != index:
                problems.append("entry %d has sequence %d"
                                % (index, entry.sequence))
            if entry.previous_hash != previous:
                problems.append("entry %d does not chain to its predecessor"
                                % index)
            recomputed = hashlib.sha256(
                canon.canonical_bytes(entry.body())).hexdigest()
            if recomputed != entry.entry_hash:
                problems.append("entry %d has been altered" % index)
            previous = entry.entry_hash
        return problems

    def merkle_root(self) -> str:
        """The Merkle root over the entry hashes, hex."""
        if not self.entries:
            return hashlib.sha256(b"").hexdigest()
        level = [bytes.fromhex(e.entry_hash) for e in self.entries]
        while len(level) > 1:
            if len(level) % 2:
                level.append(level[-1])
            level = [
                hashlib.sha256(level[i] + level[i + 1]).digest()
                for i in range(0, len(level), 2)
            ]
        return level[0].hex()

    def head(self) -> str:
        return self.entries[-1].entry_hash if self.entries else self.GENESIS

    # -- sealing -----------------------------------------------------------
    def seal(self, suite: SignerSuite, secrets: Dict[str, bytes]) -> Dict:
        """Seal the log with a quantum-resistant signature.

        The seal covers the root *and* the entry count, so truncation and
        replacement are both detectable.
        """
        import base64
        statement = {
            "format": "rootsmith-audit-seal/1",
            "algorithm": SEAL_ALGORITHM,
            "merkle_root": self.merkle_root(),
            "entry_count": len(self.entries),
            "head": self.head(),
        }
        payload = canon.canonical_bytes(statement)
        signatures = suite.sign(payload, secrets)
        statement["signatures"] = {
            name: base64.b64encode(sig).decode("ascii")
            for name, sig in signatures.items()
        }
        statement["suite"] = suite.describe()
        return statement

    @staticmethod
    def verify_seal(seal: Dict, log: "AuditLog",
                    publics: Dict[str, bytes]) -> List[str]:
        """Check a seal against a log. Returns a list of problems.

        The chain is verified first. A seal commits to the stored
        entry hashes, so an entry altered in place leaves the root
        untouched; only the chain check notices. Checking the seal
        without the chain would report a tampered log as intact.
        """
        import base64
        from .pqc import Signer

        problems: List[str] = list(log.verify())
        for field, expected in (("merkle_root", log.merkle_root()),
                                ("entry_count", len(log.entries)),
                                ("head", log.head())):
            if seal.get(field) != expected:
                problems.append("seal %s does not match the log" % field)

        statement = {k: v for k, v in seal.items()
                     if k not in ("signatures", "suite")}
        payload = canon.canonical_bytes(statement)
        signatures = seal.get("signatures") or {}
        if not signatures:
            problems.append("seal carries no signatures")
            return problems
        for name, signature in signatures.items():
            if name not in publics:
                problems.append("no public key for %s" % name)
                continue
            try:
                raw = base64.b64decode(signature.encode("ascii"))
            except Exception:
                problems.append("malformed signature for %s" % name)
                continue
            result = Signer(name).verify(payload, raw, publics[name])
            if not result.valid:
                problems.append("%s: %s" % (name, result.reason))
        return problems

    # -- serialisation -----------------------------------------------------
    def to_dict(self) -> Dict[str, object]:
        return {"entries": [e.to_dict() for e in self.entries]}

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "AuditLog":
        return cls([AuditEntry.from_dict(e)
                     for e in (data.get("entries") or [])])
