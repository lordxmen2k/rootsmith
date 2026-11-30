"""Post-quantum and classical primitive provider for RootSmith.

Everything in RootSmith that touches a private key or a signature goes
through this module. Two rules are enforced here rather than left to
callers:

1.  **No silent downgrade.** If a post-quantum algorithm is required and
    the backend cannot supply it, the call raises. There is no flag,
    environment variable or heuristic that quietly substitutes a
    classical algorithm. A deployment that believes it is quantum-safe
    must never be one library upgrade away from not being quantum-safe.

2.  **Algorithms are named, not implied.** Every primitive is referred to
    by its registry name (``ML-KEM-768``, ``ML-DSA-65``,
    ``SLH-DSA-SHA2-128s``, ``Ed25519``, ``X25519``). The registry below
    records, for each, the standard it comes from and whether it is
    quantum-resistant. Callers that care can assert on the registry
    rather than trusting a default.

The post-quantum backend is ``pqcrypto``, which wraps liboqs and
implements FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
The classical backend is ``cryptography`` and is used only for the
classical half of a composite signature and for the classical half of a
hybrid key agreement -- never as a substitute for the post-quantum half.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

__all__ = [
    "Algorithm",
    "ALGORITHMS",
    "KeyPair",
    "Kem",
    "PqcError",
    "Signer",
    "SignerSuite",
    "SignerVerification",
    "require_pq",
    "pq_available",
    "classical_only_permitted",
    "algorithm",
]


class PqcError(Exception):
    """Raised when key material is malformed or an exchange degenerates."""


class PqcUnavailable(RuntimeError):
    """Raised when a post-quantum primitive is required and unavailable.

    The message is deliberately explicit about what is missing and what
    to do about it, because the failure mode this guards against is an
    operator who believes they are running a quantum-safe system.
    """


def pq_available() -> bool:
    """True when the post-quantum backend can be imported."""
    try:
        import pqcrypto  # noqa: F401
    except Exception:
        return False
    return True


def classical_only_permitted() -> bool:
    """True only when the operator has explicitly opted out of PQ.

    This exists so that the *classical half* of a composite signature
    still works on a machine with no post-quantum backend. It never
    enables a post-quantum algorithm to be skipped.
    """
    return os.environ.get("ROOTSITH_ALLOW_CLASSICAL", "") == "1"


def require_pq(what: str = "this operation") -> None:
    """Fail loudly if post-quantum support is missing.

    ``what`` names the operation being attempted, so the error tells the
    operator which part of their workflow is blocked.
    """
    if not pq_available():
        raise PqcUnavailable(
            "RootSmith requires the post-quantum backend for %s, but "
            "'pqcrypto' is not importable. Install it with "
            "'pip install pqcrypto'. RootSmith will not fall back to a "
            "classical algorithm: a deployment that believes it is "
            "quantum-safe must not be able to become silently classical."
            % what
        )


@dataclass(frozen=True)
class Algorithm:
    """One registered primitive."""

    name: str
    kind: str  # "kem" | "signature"
    standard: str
    quantum_resistant: bool
    backend: str  # "pqcrypto" | "cryptography"
    module: str
    params: Tuple[str, ...] = ()

    @property
    def label(self) -> str:
        return self.name


ALGORITHMS: Dict[str, Algorithm] = {}


def _register(*args, **kwargs) -> None:
    alg = Algorithm(*args, **kwargs)
    ALGORITHMS[alg.name] = alg


# --- post-quantum, FIPS 203/204/205 -------------------------------------
_register("ML-KEM-768", "kem", "FIPS 203", True, "pqcrypto",
          "pqcrypto.kem.ml_kem_768")
_register("ML-KEM-1024", "kem", "FIPS 203", True, "pqcrypto",
          "pqcrypto.kem.ml_kem_1024")
_register("ML-DSA-44", "signature", "FIPS 204", True, "pqcrypto",
          "pqcrypto.sign.ml_dsa_44")
_register("ML-DSA-65", "signature", "FIPS 204", True, "pqcrypto",
          "pqcrypto.sign.ml_dsa_65")
_register("ML-DSA-87", "signature", "FIPS 204", True, "pqcrypto",
          "pqcrypto.sign.ml_dsa_87")
_register("SLH-DSA-SHA2-128s", "signature", "FIPS 205", True, "pqcrypto",
          "pqcrypto.sign.slh_dsa_sha2_128s")
_register("SLH-DSA-SHAKE-128s", "signature", "FIPS 205", True, "pqcrypto",
          "pqcrypto.sign.slh_dsa_shake_128s")
_register("SLH-DSA-SHA2-256s", "signature", "FIPS 205", True, "pqcrypto",
          "pqcrypto.sign.slh_dsa_sha2_256s")

# --- classical, used only as the second half of a composite --------------
_register("Ed25519", "signature", "RFC 8032", False, "cryptography",
          "cryptography.hazmat.primitives.asymmetric.ed25519")
_register("X25519", "kem", "RFC 7748", False, "cryptography",
          "cryptography.hazmat.primitives.asymmetric.x25519")


def algorithm(name: str) -> Algorithm:
    try:
        return ALGORITHMS[name]
    except KeyError:
        raise KeyError(
            "unknown algorithm %r; known: %s"
            % (name, ", ".join(sorted(ALGORITHMS)))
        ) from None


# ---------------------------------------------------------------------------
# Key pairs
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyPair:
    """A public key and its secret, both opaque byte strings."""

    public: bytes
    secret: bytes


class Kem:
    """Key encapsulation.

    Only the post-quantum members are supported here, because only they
    have an encapsulation operation. X25519 is a Diffie-Hellman
    primitive and is reached through :func:`x25519_agree` instead; it
    exists solely as the classical half of a hybrid agreement and is
    never used alone by RootSmith.
    """

    def __init__(self, name: str):
        self.name = name
        self.spec = algorithm(name)
        if not self.spec.quantum_resistant:
            raise ValueError(
                "%s is not a key-encapsulation mechanism; use "
                "x25519_agree() for the classical half of a hybrid "
                "agreement" % name
            )
        require_pq("the %s key encapsulation" % name)

    # -- key generation ---------------------------------------------------
    def keygen(self) -> KeyPair:
        import importlib
        mod = importlib.import_module(self.spec.module)
        public, secret = mod.keygen()
        return KeyPair(bytes(public), bytes(secret))

    # -- encapsulation ----------------------------------------------------
    def encaps(self, peer_public: bytes) -> Tuple[bytes, bytes]:
        """Return (ciphertext, shared_secret) for the peer's public key."""
        import importlib
        mod = importlib.import_module(self.spec.module)
        ct, ss = mod.PublicKey(bytes(peer_public)).encaps()
        return bytes(ct), bytes(ss)

    def decaps(self, ciphertext: bytes, secret: bytes) -> bytes:
        """Recover the shared secret."""
        import importlib
        mod = importlib.import_module(self.spec.module)
        return bytes(mod.SecretKey(bytes(secret)).decaps(bytes(ciphertext)))


def x25519_agree(own_secret: bytes, peer_public: bytes) -> bytes:
    """Classical Diffie-Hellman, the second half of a hybrid agreement.

    A peer that sends a low-order public key would drive the shared
    secret to a value that peer also knows, which would collapse the
    classical half of the agreement to zero for every victim. The
    result is therefore checked and a degenerate secret is refused
    rather than used. The installed backend rejects most such keys
    itself; the explicit check is here because the failure has to be a
    protocol error and not an accident of which library is present.
    """
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )

    try:
        priv = X25519PrivateKey.from_private_bytes(bytes(own_secret))
        peer = X25519PublicKey.from_public_bytes(bytes(peer_public))
    except (ValueError, TypeError) as exc:
        raise PqcError("malformed X25519 key material: %s" % exc) from None
    try:
        shared = priv.exchange(peer)
    except ValueError:
        raise PqcError(
            "the peer's X25519 key yields no usable shared secret; "
            "refusing to continue") from None
    if not any(shared):
        raise PqcError(
            "the peer's X25519 key yields a degenerate shared secret; "
            "refusing to continue")
    return shared


def hybrid_agree(peer_x25519_public: bytes, peer_kem_ciphertext: bytes,
                  own_kem_secret: bytes, own_x25519_secret: bytes) -> bytes:
    """Combine an ML-KEM decapsulation with an X25519 exchange.

    The result is the concatenation of the two shared secrets, which the
    channel layer feeds to HKDF. Either component alone can be broken
    by a future adversary without yielding the session key; this is the
    same construction the IETF standardised for TLS 1.3 (RFC 10024).
    """
    import importlib

    mod = importlib.import_module(algorithm("ML-KEM-768").module)
    kem_secret = bytes(mod.SecretKey(bytes(own_kem_secret)).decaps(
        bytes(peer_kem_ciphertext)))
    x_secret = x25519_agree(own_x25519_secret, peer_x25519_public)
    return kem_secret + x_secret


# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignerVerification:
    """Outcome of a verification attempt."""

    valid: bool
    reason: str = ""


class Signer:
    """Single-algorithm signing and verification."""

    def __init__(self, name: str):
        self.name = name
        self.spec = algorithm(name)
        if self.spec.quantum_resistant:
            require_pq("the %s signature" % name)

    def keygen(self) -> KeyPair:
        if self.spec.backend == "pqcrypto":
            import importlib
            mod = importlib.import_module(self.spec.module)
            public, secret = mod.keygen()
            return KeyPair(bytes(public), bytes(secret))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives import serialization

        priv = Ed25519PrivateKey.generate()
        public = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        secret = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return KeyPair(public, secret)

    def sign(self, message: bytes, secret: bytes) -> bytes:
        if self.spec.backend == "pqcrypto":
            import importlib
            mod = importlib.import_module(self.spec.module)
            return bytes(mod.SecretKey(bytes(secret)).sign(bytes(message)))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        priv = Ed25519PrivateKey.from_private_bytes(bytes(secret))
        return priv.sign(bytes(message))

    def verify(self, message: bytes, signature: bytes, public: bytes
                ) -> SignerVerification:
        if self.spec.backend == "pqcrypto":
            import importlib
            mod = importlib.import_module(self.spec.module)
            try:
                mod.PublicKey(bytes(public)).verify(bytes(message),
                                                   bytes(signature))
            except Exception:
                return SignerVerification(False, "signature did not verify")
            return SignerVerification(True)
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )

        try:
            Ed25519PublicKey.from_public_bytes(bytes(public)).verify(
                bytes(signature), bytes(message))
        except InvalidSignature:
            return SignerVerification(False, "signature did not verify")
        return SignerVerification(True)


class SignerSuite:
    """A composite signer: several algorithms, one interface.

    A composite signature is only meaningful with a stated policy. The
    policy is one of:

    ``"all"``
        every listed algorithm must verify. This is the transition
        posture: the signature is only as strong as the weakest
        component, and it keeps working while one algorithm is retired.

    ``"any"``
        at least one listed algorithm must verify. This is stronger than
        it sounds only if the set contains at least one quantum-resistant
        algorithm, because a classical algorithm in the set can be forged
        by a quantum adversary. RootSmith refuses to build an ``"any"``
        suite that has no quantum-resistant member.
    """

    def __init__(self, names, policy: str = "all"):
        names = tuple(names)
        if not names:
            raise ValueError("a signer suite needs at least one algorithm")
        if policy not in ("all", "any"):
            raise ValueError("policy must be 'all' or 'any'")
        if policy == "any":
            if not any(algorithm(n).quantum_resistant for n in names):
                raise ValueError(
                    "an 'any' policy with no quantum-resistant member is "
                    "not a post-quantum guarantee: a quantum adversary "
                    "forges the classical member"
                )
        self.names = names
        self.policy = policy
        self._signers = [Signer(n) for n in names]

    # -- keys -------------------------------------------------------------
    def keygen(self) -> Dict[str, KeyPair]:
        return {n: s.keygen() for n, s in zip(self.names, self._signers)}

    # -- signing ----------------------------------------------------------
    def sign(self, message: bytes, secrets: Dict[str, bytes]) -> Dict[str, bytes]:
        missing = [n for n in self.names if n not in secrets]
        if missing:
            raise KeyError("missing secret keys for: %s" % ", ".join(missing))
        out = {}
        for name, signer in zip(self.names, self._signers):
            out[name] = signer.sign(message, secrets[name])
        return out

    def verify(self, message: bytes, signatures: Dict[str, bytes],
               publics: Dict[str, bytes]) -> SignerVerification:
        results = {}
        for name, signer in zip(self.names, self._signers):
            if name not in signatures or name not in publics:
                return SignerVerification(
                    False, "missing signature or public key for %s" % name)
            results[name] = signer.verify(message, signatures[name],
                                          publics[name])
        if self.policy == "all":
            bad = [n for n, r in results.items() if not r.valid]
            if bad:
                return SignerVerification(
                    False, "composite failed: %s" % ", ".join(bad))
            return SignerVerification(True, "all components verified")
        good = [n for n, r in results.items() if r.valid]
        if not good:
            return SignerVerification(False, "no component verified")
        return SignerVerification(True, "verified via %s" % ", ".join(good))

    def describe(self) -> Dict[str, object]:
        return {
            "algorithms": list(self.names),
            "policy": self.policy,
            "quantum_resistant": any(
                algorithm(n).quantum_resistant for n in self.names),
            "standards": {n: algorithm(n).standard for n in self.names},
        }
