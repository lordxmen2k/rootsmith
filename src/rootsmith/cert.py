"""RootSmith certificates: a minimal trust domain with no corporate anchor.

The point of this format is that a person or a small organisation can
be their own certificate authority. Nothing here requires a browser
trust store, a commercial CA, a network of validators, or any external
service to be reachable. The only thing that has to exist is one root
key, held by the operator, that signs the certificates in its own trust
domain.

Why not X.509? Because the widely deployed X.509 toolchains -- the
Python ``cryptography`` library among them -- cannot sign with
ML-DSA or SLH-DSA, and because X.509's extension mechanism would be
carrying a payload nothing in this project reads. The format below is
deliberately small, and it is documented rather than standard, so that
an operator can read the whole of it in an afternoon.

A certificate is a canonical JSON document with two extra members.
``public_keys`` are the *subject's* keys: the ones other parties use
to check signatures the subject makes. ``signatures`` were made by the
*issuer*: one per algorithm in the issuer's suite. The signed bytes are
the canonical form of the document with ``signatures`` removed, so the
signature covers every field except itself.

The two sets are kept apart on purpose. Conflating them is the
classic way to write a verifier that always fails, or worse, always
passes. A leaf's own key suite and the issuer's signing suite are
also kept apart, because a certificate authority that signs with
ML-DSA should be able to issue a leaf whose key is SLH-DSA.

The format is deliberately *not* a general-purpose PKI. It has one
issuer, one trust domain, and no name-chaining beyond root to leaf.
That is the whole scope of what RootSmith needs, and anything wider
would be a general PKI with all of the general PKI's problems.
"""

from __future__ import annotations

import base64
import datetime as _dt
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import canon
from .pqc import ALGORITHMS, SignerSuite, algorithm

__all__ = ["Certificate", "CertificateError", "build_root", "issue_leaf",
           "load_certificate", "verify_certificate"]


class CertificateError(Exception):
    """Raised when a certificate is malformed or fails verification."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _iso(moment: _dt.datetime) -> str:
    return moment.astimezone(_dt.timezone.utc).isoformat(timespec="seconds")


def _parse(value: str) -> _dt.datetime:
    return _dt.datetime.fromisoformat(value)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class Certificate:
    """One certificate in a RootSmith trust domain."""

    kind: str                       # "root" | "leaf"
    serial: str
    subject: Dict[str, str]
    issuer: str
    not_before: str
    not_after: str
    public_keys: Dict[str, str]     # the SUBJECT's keys, algorithm -> base64
    signer_algorithms: List[str]    # the algorithms the ISSUER signed with
    signature_policy: str            # "all" | "any"
    extensions: Dict[str, object] = field(default_factory=dict)
    signatures: Dict[str, str] = field(default_factory=dict)

    # -- construction ------------------------------------------------------
    def unsigned_body(self) -> Dict[str, object]:
        """The document that the signatures cover."""
        return {
            "format": "rootsmith-certificate/1",
            "kind": self.kind,
            "serial": self.serial,
            "subject": dict(self.subject),
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "public_keys": dict(self.public_keys),
            "signer_algorithms": list(self.signer_algorithms),
            "signature_policy": self.signature_policy,
            "extensions": dict(self.extensions),
        }

    def signed_bytes(self) -> bytes:
        return canon.canonical_bytes(self.unsigned_body())

    def to_dict(self) -> Dict[str, object]:
        body = self.unsigned_body()
        body["signatures"] = dict(self.signatures)
        return body

    @classmethod
    def from_dict(cls, data: Dict[str, object]) -> "Certificate":
        try:
            return cls(
                kind=str(data["kind"]),
                serial=str(data["serial"]),
                subject=dict(data["subject"]),
                issuer=str(data["issuer"]),
                not_before=str(data["not_before"]),
                not_after=str(data["not_after"]),
                public_keys=dict(data["public_keys"]),
                signer_algorithms=list(data.get("signer_algorithms")
                                      or sorted(data["public_keys"])),
                signature_policy=str(data["signature_policy"]),
                extensions=dict(data.get("extensions") or {}),
                signatures=dict(data.get("signatures") or {}),
            )
        except (KeyError, TypeError) as exc:
            raise CertificateError("malformed certificate: %s" % exc) from exc

    def public_key(self, name: str) -> bytes:
        try:
            return _unb64(self.public_keys[name])
        except KeyError:
            raise CertificateError(
                "certificate has no %s public key" % name) from None


def load_certificate(document: Dict[str, object]) -> Certificate:
    """Parse a certificate from its canonical dictionary form."""
    return Certificate.from_dict(document)


def build_root(subject: Dict[str, str], suite: SignerSuite,
               secrets: Dict[str, bytes], public_keys: Dict[str, bytes],
               lifetime_days: int = 3650) -> Certificate:
    """Create a self-signed root certificate.

    The root is the trust anchor for the whole domain. Its private key
    should be kept offline; nothing else in RootSmith needs it after
    the leaves are issued.
    """
    now = _now()
    serial = str(uuid.uuid4())
    cert = Certificate(
        kind="root",
        serial=serial,
        subject=dict(subject),
        issuer=serial,
        not_before=_iso(now - _dt.timedelta(minutes=5)),
        not_after=_iso(now + _dt.timedelta(days=lifetime_days)),
        public_keys={name: _b64(public_keys[name]) for name in suite.names},
        signer_algorithms=list(suite.names),
        signature_policy=suite.policy,
        extensions={"root": True},
    )
    cert.signatures = {
        name: _b64(sig)
        for name, sig in suite.sign(cert.signed_bytes(), secrets).items()
    }
    return cert


def issue_leaf(root: Certificate, subject: Dict[str, str],
               leaf_suite: SignerSuite, issuer_secrets: Dict[str, bytes],
               leaf_public_keys: Dict[str, bytes],
               lifetime_days: int = 90,
               extensions: Optional[Dict[str, object]] = None) -> Certificate:
    """Issue a leaf certificate under ``root``.

    ``leaf_suite`` selects the *leaf's* key suite. The certificate is
    signed with the root's own suite, which is recorded in
    ``signer_algorithms``. A leaf may therefore hold an SLH-DSA key
    under an ML-DSA root, or the other way round.
    """
    now = _now()
    leaf = Certificate(
        kind="leaf",
        serial=str(uuid.uuid4()),
        subject=dict(subject),
        issuer=root.serial,
        not_before=_iso(now - _dt.timedelta(minutes=5)),
        not_after=_iso(now + _dt.timedelta(days=lifetime_days)),
        public_keys={name: _b64(leaf_public_keys[name])
                     for name in leaf_suite.names},
        signer_algorithms=list(root.signer_algorithms),
        signature_policy=root.signature_policy,
        extensions=dict(extensions or {}),
    )
    # the certificate is signed with the *issuer's* suite, which is not
    # necessarily the leaf's key suite
    issuer_suite = SignerSuite(list(root.signer_algorithms),
                                policy=root.signature_policy)
    missing = [n for n in root.signer_algorithms if n not in issuer_secrets]
    if missing:
        raise CertificateError(
            "the issuer's secret keys are missing for: %s" % ", ".join(missing))
    leaf.signatures = {
        name: _b64(sig)
        for name, sig in issuer_suite.sign(leaf.signed_bytes(),
                                           issuer_secrets).items()
    }
    return leaf


def verify_certificate(cert: Certificate, issuer: Optional[Certificate] = None,
                       at: Optional[_dt.datetime] = None,
                       require_pq: bool = True) -> List[str]:
    """Verify a certificate. Returns a list of problems; empty means valid.

    The distinction that matters here: a certificate carries two sets of
    keys. ``public_keys`` are the *subject's* keys, which other parties
    use to check signatures the subject makes. ``signatures`` were made by
    the *issuer*, and are checked with the issuer's keys. Conflating the
    two is the classic way to write a verifier that always fails or
    always passes.

    Checks performed:

    * every signature the issuer was expected to make verifies over the
      signed bytes, using the issuer's public keys;
    * the signature policy is satisfied;
    * the certificate is inside its validity window;
    * if an issuer is given, the issuer's serial matches the
      certificate's issuer field and the issuer is a root;
    * if ``require_pq`` is set, both the signing algorithm and the
      subject's key must include a quantum-resistant algorithm.
    """
    problems: List[str] = []

    if cert.kind not in ("root", "leaf"):
        problems.append("unknown certificate kind %r" % cert.kind)

    # -- validity window ---------------------------------------------------
    moment = at or _now()
    try:
        if moment < _parse(cert.not_before):
            problems.append("certificate is not yet valid")
        if moment > _parse(cert.not_after):
            problems.append("certificate has expired")
    except ValueError:
        problems.append("malformed validity window")

    # -- issuer binding ----------------------------------------------------
    if issuer is not None:
        if issuer.serial != cert.issuer:
            problems.append("issuer serial does not match the certificate")
        if issuer.kind != "root":
            problems.append("issuer is not a root certificate")
    elif cert.kind == "root":
        if cert.issuer != cert.serial:
            problems.append("a root certificate must be self-issued")

    # -- signatures --------------------------------------------------------
    if not cert.signatures:
        problems.append("certificate carries no signatures")
        return problems

    signer_keys = issuer.public_keys if issuer is not None else cert.public_keys
    expected = list(cert.signer_algorithms)
    verifying = []
    for name in expected:
        alg = ALGORITHMS.get(name)
        if alg is None:
            problems.append("unknown algorithm %r in certificate" % name)
            continue
        if name not in cert.signatures:
            problems.append("no signature for %s" % name)
            continue
        if name not in signer_keys:
            problems.append("issuer holds no %s public key" % name)
            continue
        try:
            public = _unb64(signer_keys[name])
            raw = _unb64(cert.signatures[name])
        except Exception:
            problems.append("malformed key material for %s" % name)
            continue
        from .pqc import Signer
        result = Signer(name).verify(cert.signed_bytes(), raw, public)
        if result.valid:
            verifying.append(name)
        else:
            problems.append("%s: %s" % (name, result.reason))

    if not verifying:
        problems.append("no algorithm verified the certificate")
        return problems

    if cert.signature_policy == "all" and len(verifying) != len(expected):
        problems.append("policy 'all' requires every signature to verify")
    if cert.signature_policy not in ("all", "any"):
        problems.append("unknown signature policy %r" % cert.signature_policy)

    if require_pq:
        if not any(ALGORITHMS[n].quantum_resistant for n in verifying):
            problems.append(
                "no quantum-resistant algorithm signed this certificate")
        subject_pq = [n for n in cert.public_keys
                     if ALGORITHMS.get(n) and ALGORITHMS[n].quantum_resistant]
        if not subject_pq:
            problems.append(
                "the subject holds no quantum-resistant public key")

    return problems
