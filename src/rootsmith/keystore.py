"""Key custody.

The security of the whole system depends on one separation: the
component that *proposes* an action must not be able to *sign* it.

This module is the only place in RootSmith that reads private key
material, and it is deliberately not importable from the agent-facing
code. ``rootsmith.agent`` is the model-facing module; it never imports
this one. There is a test that enforces that, because a boundary that
is only a convention is not a boundary.

On disk, a keystore is a directory holding one file per
(identity, algorithm) pair, each mode 0600, inside a directory of mode
0700. The metadata file carries no secret material.

This is a file backend and it is honest about being one: on a machine
where the agent runs with the same privileges as everything else, an
attacker who can read the agent's process memory can probably read
these files too. The backend exists so that the *architecture* is
correct and so that the key can be moved behind a real boundary --
an HSM, a PKCS#11 token, a separate signing service -- without changing
anything above it. :class:`KeyCustody` is the interface those backends
implement.
"""

from __future__ import annotations

import json
import os
from typing import Dict, List, Optional

__all__ = ["Keystore", "KeyCustody", "KeystoreError"]


class KeystoreError(Exception):
    """Raised for keystore misuse or missing key material."""


class KeyCustody:
    """Interface a key backend implements.

    A backend that holds keys in hardware implements the same methods
    and the rest of RootSmith is unchanged.
    """

    def public_key(self, key_id: str) -> bytes:
        raise NotImplementedError

    def public_keys(self, key_id: str) -> Dict[str, bytes]:
        raise NotImplementedError

    def sign(self, key_id: str, message: bytes) -> bytes:
        raise NotImplementedError

    def sign_with(self, key_id: str, message: bytes) -> Dict[str, str]:
        raise NotImplementedError

    def algorithms(self) -> List[str]:
        raise NotImplementedError


class Keystore(KeyCustody):
    """File-backed key custody, one secret file per algorithm."""

    METADATA = "keystore.json"

    def __init__(self, directory: str):
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass

    # -- paths -------------------------------------------------------------
    def _path(self, key_id: str, algorithm: str) -> str:
        for part in (key_id, algorithm):
            if not part or "/" in part or part.startswith("."):
                raise KeystoreError("illegal key id %r" % part)
        return os.path.join(self.directory, key_id + "__" + algorithm + ".key")

    def _metadata_path(self) -> str:
        return os.path.join(self.directory, self.METADATA)

    # -- metadata ----------------------------------------------------------
    def _metadata(self) -> Dict[str, dict]:
        try:
            with open(self._metadata_path(), "r", encoding="utf-8") as handle:
                return json.load(handle)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise KeystoreError("corrupt keystore metadata: %s" % exc) from exc

    def _write_metadata(self, metadata: Dict[str, dict]) -> None:
        with open(self._metadata_path(), "w", encoding="utf-8") as handle:
            json.dump(metadata, handle, indent=2, sort_keys=True)
        try:
            os.chmod(self._metadata_path(), 0o600)
        except OSError:
            pass

    # -- writing -----------------------------------------------------------
    def put_suite(self, key_id: str, secrets: Dict[str, bytes],
                  publics: Optional[Dict[str, bytes]] = None) -> None:
        """Store one or more secret keys under a single identity."""
        if not secrets:
            raise KeystoreError("no secret material supplied")
        metadata = self._metadata()
        record: Dict[str, object] = {"suite": sorted(secrets.keys())}
        for algorithm, secret in secrets.items():
            path = self._path(key_id, algorithm)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(secret)
            if publics and algorithm in publics:
                record.setdefault("public", {})  # type: ignore[union-attr]
                record["public"][algorithm] = publics[algorithm].hex()  # type: ignore[index]
        metadata[key_id] = record
        self._write_metadata(metadata)

    def put(self, key_id: str, secret: bytes, algorithm: str,
            public: Optional[bytes] = None) -> None:
        """Store a single secret key."""
        publics = {algorithm: public} if public is not None else None
        self.put_suite(key_id, {algorithm: secret}, publics)

    # -- reading -----------------------------------------------------------
    def ids(self) -> List[str]:
        return sorted(self._metadata().keys())

    def algorithms(self) -> List[str]:
        out: List[str] = []
        for key_id in self.ids():
            for algorithm in self._metadata()[key_id].get("suite", []):
                if algorithm not in out:
                    out.append(algorithm)
        return out

    def suite_for(self, key_id: str) -> List[str]:
        """The algorithm suite recorded for one identity."""
        record = self._metadata().get(key_id)
        if record is None:
            raise KeystoreError("no such key %r" % key_id)
        return list(record.get("suite", []))

    def public_key(self, key_id: str) -> bytes:
        """The public key of the first algorithm in the suite."""
        keys = self.public_keys(key_id)
        if not keys:
            raise KeystoreError("no public key recorded for %r" % key_id)
        return next(iter(keys.values()))

    def public_keys(self, key_id: str) -> Dict[str, bytes]:
        record = self._metadata().get(key_id)
        if record is None:
            raise KeystoreError("no such key %r" % key_id)
        stored = record.get("public") or {}
        return {name: bytes.fromhex(value)
                for name, value in stored.items()}

    def secret(self, key_id: str, algorithm: str) -> bytes:
        try:
            with open(self._path(key_id, algorithm), "rb") as handle:
                return handle.read()
        except FileNotFoundError:
            raise KeystoreError(
                "no secret for %r under %r" % (key_id, algorithm)) from None

    # -- signing -----------------------------------------------------------
    def sign(self, key_id: str, message: bytes) -> bytes:
        """Sign with the first algorithm in the suite."""
        from .pqc import Signer
        record = self._metadata().get(key_id)
        if record is None:
            raise KeystoreError("no such key %r" % key_id)
        algorithm = record.get("suite", [None])[0]
        if algorithm is None:
            raise KeystoreError("no algorithm recorded for %r" % key_id)
        return Signer(algorithm).sign(message, self.secret(key_id, algorithm))

    def sign_with(self, key_id: str, message: bytes) -> Dict[str, str]:
        """Sign with every algorithm in the suite, one signature each."""
        import base64
        from .pqc import Signer
        record = self._metadata().get(key_id)
        if record is None:
            raise KeystoreError("no such key %r" % key_id)
        out: Dict[str, str] = {}
        for algorithm in record.get("suite", []):
            signature = Signer(algorithm).sign(
                message, self.secret(key_id, algorithm))
            out[algorithm] = base64.b64encode(signature).decode("ascii")
        return out
