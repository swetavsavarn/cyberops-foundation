"""HMAC signing key lifecycle — no silent regeneration (Phase 4E-1).

Ordinary callers must use FoundationStore key-meta / recovery APIs.
Raw key material loaders are package-internal (_load_*). Underscore names are
not a security boundary against hostile in-process code or key-file access.
"""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Literal, Optional

from .schema import new_id, utc_now
from .scope_exceptions import KeyLifecycleError

_SAFE_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

CatalogOutcome = Literal["committed", "recovered"]


@dataclass
class KeyMeta:
    key_id: str
    path_rel: str
    status: str  # active | retired | revoked
    created_at: datetime
    revoked_at: Optional[datetime] = None


@dataclass(frozen=True)
class KeyCatalogResult:
    """
    Result of a key lifecycle op that updates hmac_keys.

    catalog_outcome:
      - committed: SQLite catalog transaction succeeded
      - recovered: SQLite write failed; catalog was reconciled to filesystem.
        This is NOT an ordinary DB commit. Filesystem changes from the op remain.
    """

    meta: KeyMeta
    catalog_outcome: CatalogOutcome

    @property
    def key_id(self) -> str:
        return self.meta.key_id

    @property
    def path_rel(self) -> str:
        return self.meta.path_rel

    @property
    def status(self) -> str:
        return self.meta.status

    @property
    def created_at(self):
        return self.meta.created_at

    @property
    def revoked_at(self):
        return self.meta.revoked_at


class KeyLifecycle:
    """
    Layout:
      <root>/keys/hmac/<key_id>.key
      <root>/keys/hmac/current   # text file containing key_id
    """

    def __init__(
        self,
        root: Path | str,
        audit: Optional[Callable[..., None]] = None,
    ):
        self.root = Path(root).expanduser().resolve()
        self.keys_dir = self.root / "keys" / "hmac"
        self.current_ptr = self.keys_dir / "current"
        self._audit = audit or (lambda *a, **k: None)

    def initialize_keys(self) -> KeyMeta:
        """Explicit user action only — creates first key."""
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.keys_dir, 0o700)
            os.chmod(self.root / "keys", 0o700)
        except OSError:
            pass
        if self.current_ptr.exists():
            raise KeyLifecycleError("keys already initialized; use rotate()")
        return self._create_key(status="active", set_current=True, event="key_generated")

    def get_current_meta(self) -> KeyMeta:
        meta, _ = self._load_current_material()
        return meta

    def get_meta(self, key_id: str) -> KeyMeta:
        meta, _ = self._load_key_material(key_id)
        return meta

    def _load_current_material(self) -> tuple[KeyMeta, bytes]:
        if not self.current_ptr.exists():
            raise KeyLifecycleError("HMAC current key missing; call initialize_keys()")
        key_id = self.current_ptr.read_text(encoding="utf-8").strip()
        return self._load_key_material(key_id)

    def _load_key_material(self, key_id: str) -> tuple[KeyMeta, bytes]:
        """Internal: load key material. Not for ordinary application callers."""
        if not _SAFE_KEY_ID.match(key_id or ""):
            raise KeyLifecycleError("invalid key_id")
        path = self.keys_dir / f"{key_id}.key"
        if not path.exists():
            raise KeyLifecycleError(f"HMAC key file missing: {key_id}")
        data = path.read_bytes()
        if len(data) < 32:
            raise KeyLifecycleError(f"HMAC key corrupt/short: {key_id}")
        revoked = self.is_revoked(key_id)
        rev_at = None
        if revoked:
            try:
                rev_at = datetime.fromisoformat(
                    (self.keys_dir / f"{key_id}.revoked").read_text(encoding="utf-8").strip()
                )
            except Exception:
                rev_at = utc_now()
        meta = KeyMeta(
            key_id=key_id,
            path_rel=f"keys/hmac/{key_id}.key",
            status="revoked" if revoked else "active",
            created_at=utc_now(),
            revoked_at=rev_at,
        )
        return meta, data

    def rotate(self) -> KeyMeta:
        if not self.current_ptr.exists():
            raise KeyLifecycleError("cannot rotate: not initialized")
        old_id = self.current_ptr.read_text(encoding="utf-8").strip()
        new_meta = self._create_key(status="active", set_current=True, event="key_rotated")
        self._audit(
            "key_rotated",
            "hmac_key",
            new_meta.key_id,
            {"previous_key_id": old_id},
        )
        return new_meta

    def revoke(self, key_id: str) -> None:
        if not _SAFE_KEY_ID.match(key_id or ""):
            raise KeyLifecycleError("invalid key_id")
        path = self.keys_dir / f"{key_id}.key"
        if not path.exists():
            raise KeyLifecycleError(f"unknown key_id: {key_id}")
        rev = self.keys_dir / f"{key_id}.revoked"
        rev.write_text(utc_now().isoformat(), encoding="utf-8")
        os.chmod(rev, 0o600)
        self._audit("key_revoked", "hmac_key", key_id, {})

    def is_revoked(self, key_id: str) -> bool:
        if not key_id:
            return False
        return (self.keys_dir / f"{key_id}.revoked").exists()

    def recover_from_backup(
        self, key_id: str, key_bytes: bytes, *, set_current: bool = False
    ) -> KeyMeta:
        """Write backup material. Caller (store) must enforce privileged gates."""
        if not _SAFE_KEY_ID.match(key_id or ""):
            raise KeyLifecycleError("invalid key_id")
        if not isinstance(key_bytes, (bytes, bytearray)) or len(key_bytes) < 32:
            raise KeyLifecycleError("backup key too short")
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        path = self.keys_dir / f"{key_id}.key"
        if path.exists():
            raise KeyLifecycleError("key_id already exists")
        self._atomic_write_bytes(path, bytes(key_bytes))
        if set_current:
            self._atomic_write_text(self.current_ptr, key_id)
        meta = KeyMeta(
            key_id=key_id,
            path_rel=f"keys/hmac/{key_id}.key",
            status="active",
            created_at=utc_now(),
        )
        # Audit without secrets — store also audits with operator_claim
        self._audit("key_recovered", "hmac_key", key_id, {"set_current": set_current})
        return meta

    def _create_key(self, *, status: str, set_current: bool, event: str) -> KeyMeta:
        key_id = new_id("kms")
        key = secrets.token_bytes(32)
        path = self.keys_dir / f"{key_id}.key"
        self._atomic_write_bytes(path, key)
        if set_current:
            self._atomic_write_text(self.current_ptr, key_id)
        meta = KeyMeta(
            key_id=key_id,
            path_rel=f"keys/hmac/{key_id}.key",
            status=status,
            created_at=utc_now(),
        )
        self._audit(event, "hmac_key", key_id, {})
        return meta

    def _atomic_write_bytes(self, path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        try:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(str(tmp), str(path))
            os.chmod(path, 0o600)
        except Exception:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
            raise

    def _atomic_write_text(self, path: Path, text: str) -> None:
        self._atomic_write_bytes(path, text.encode("utf-8"))
