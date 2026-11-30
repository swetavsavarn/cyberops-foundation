"""Immutable evidence vault: content-addressed files + metadata."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar, Union

from .schema import EvidenceKind, EvidenceMeta, new_id, utc_now, _assert_no_secrets
from .scope_exceptions import StoreClosedError

BytesLike = Union[bytes, bytearray, memoryview]

_F = TypeVar("_F", bound=Callable[..., Any])


class VaultLifecycle:
    """
    Open/closed gate shared by an EvidenceVault and its owning FoundationStore.

    Closing the gate invalidates *every* reference to that vault instance
    (including ones obtained before FoundationStore.close()). A later
    FoundationStore on the same root creates a new vault + gate.
    """

    __slots__ = ("_open",)

    def __init__(self) -> None:
        self._open = True

    @property
    def is_open(self) -> bool:
        return self._open

    def close(self) -> None:
        """Idempotent. After close, vault instance methods raise StoreClosedError."""
        self._open = False

    def ensure_open(self) -> None:
        if not self._open:
            raise StoreClosedError(
                "EvidenceVault is closed because its FoundationStore is closed"
            )


def _require_vault_open(method: _F) -> _F:
    @functools.wraps(method)
    def wrapped(self: "EvidenceVault", *args: Any, **kwargs: Any) -> Any:
        self._lifecycle.ensure_open()
        return method(self, *args, **kwargs)

    return wrapped  # type: ignore[return-value]


class EvidenceVault:
    """
    Store evidence under <root>/objects/ab/cd/<sha256> and index metadata in the DB
    via FoundationStore. This class handles filesystem integrity only.

    When owned by FoundationStore, the store injects a VaultLifecycle. Closing the
    store closes that gate: all public instance methods on this vault (including
    held references) raise StoreClosedError. Standalone vaults use an always-open
    lifecycle unless a gate is provided.

    Path attributes (``root``, ``objects``, ``tmp``) remain readable after close
    (S1-A accepted residual; see docs/THREAT_MODEL.md); they are not a mutation
    API. Methods still raise StoreClosedError. Static helpers (``sha256_*``) are
    pure and unaffected by lifecycle.
    """

    def __init__(
        self,
        root: Path | str,
        *,
        lifecycle: Optional[VaultLifecycle] = None,
    ):
        self._lifecycle = lifecycle if lifecycle is not None else VaultLifecycle()
        self.root = Path(root).expanduser().resolve()
        self.objects = self.root / "objects"
        self.tmp = self.root / "tmp"
        self.objects.mkdir(parents=True, exist_ok=True)
        self.tmp.mkdir(parents=True, exist_ok=True)
        # Restrictive perms on vault root when we own creation
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def _ensure_open(self) -> None:
        self._lifecycle.ensure_open()

    @staticmethod
    def sha256_bytes(data: BytesLike) -> str:
        h = hashlib.sha256()
        h.update(bytes(data))
        return h.hexdigest()

    @staticmethod
    def sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    @_require_vault_open
    def object_path_for_hash(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("invalid sha256")
        return self.objects / sha256[:2] / sha256[2:4] / sha256

    @_require_vault_open
    def store_bytes(
        self,
        data: BytesLike,
        *,
        kind: EvidenceKind,
        source_tool: str,
        media_type: str = "application/octet-stream",
        run_id: str = "",
        finding_ids: Optional[list[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> EvidenceMeta:
        meta_dict = dict(metadata or {})
        _assert_no_secrets(meta_dict, "evidence.metadata")
        raw = bytes(data)
        digest = self.sha256_bytes(raw)
        dest = self.object_path_for_hash(digest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            # atomic write
            fd, tmp_name = tempfile.mkstemp(dir=self.tmp)
            try:
                with os.fdopen(fd, "wb") as tmp:
                    tmp.write(raw)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                os.replace(tmp_name, dest)
                os.chmod(dest, 0o600)
            finally:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
        else:
            # Integrity check — never overwrite
            existing = self.sha256_file(dest)
            if existing != digest:
                raise RuntimeError(f"hash collision or corruption at {dest}")

        rel = str(dest.relative_to(self.root))
        return EvidenceMeta(
            evidence_id=new_id("ev"),
            kind=kind,
            source_tool=source_tool,
            collected_at=utc_now(),
            sha256=digest,
            relative_path=rel,
            media_type=media_type,
            run_id=run_id,
            finding_ids=list(finding_ids or []),
            metadata=meta_dict,
        )

    @_require_vault_open
    def store_http_exchange(
        self,
        *,
        request: dict[str, Any],
        response: dict[str, Any],
        source_tool: str,
        run_id: str = "",
        finding_ids: Optional[list[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> EvidenceMeta:
        # Strip obvious secret headers from stored JSON copies
        req = _redact_http_headers(dict(request))
        resp = _redact_http_headers(dict(response))
        payload = {
            "request": req,
            "response": resp,
        }
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        meta = dict(metadata or {})
        meta.setdefault("has_request", True)
        meta.setdefault("has_response", True)
        return self.store_bytes(
            blob,
            kind=EvidenceKind.HTTP_EXCHANGE,
            source_tool=source_tool,
            media_type="application/json",
            run_id=run_id,
            finding_ids=finding_ids,
            metadata=meta,
        )

    @_require_vault_open
    def store_file_reference(
        self,
        source_path: Path | str,
        *,
        kind: EvidenceKind,
        source_tool: str,
        media_type: str = "application/octet-stream",
        run_id: str = "",
        finding_ids: Optional[list[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
        copy: bool = True,
    ) -> EvidenceMeta:
        """
        Ingest an existing file into the vault (copy by default; preserves original source).

        Streams the source in 1 MiB chunks into a temp object while hashing —
        never loads the whole file into RAM (Amazon-scale safety).
        """
        src = Path(source_path)
        if not src.is_file():
            raise FileNotFoundError(f"evidence source not found: {src}")
        if not copy:
            raise ValueError("copy=False is unsupported; vault always preserves its own copy")
        meta_dict = dict(metadata or {})
        _assert_no_secrets(meta_dict, "evidence.metadata")
        meta_dict["original_filename"] = src.name

        chunk_size = 1024 * 1024
        digest_hasher = hashlib.sha256()
        fd, tmp_name = tempfile.mkstemp(dir=self.tmp)
        try:
            with os.fdopen(fd, "wb") as tmp, src.open("rb") as inf:
                while True:
                    chunk = inf.read(chunk_size)
                    if not chunk:
                        break
                    digest_hasher.update(chunk)
                    tmp.write(chunk)
                tmp.flush()
                os.fsync(tmp.fileno())
            digest = digest_hasher.hexdigest()
            dest = self.object_path_for_hash(digest)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                os.replace(tmp_name, dest)
                os.chmod(dest, 0o600)
                tmp_name = ""  # ownership transferred
            else:
                existing = self.sha256_file(dest)
                if existing != digest:
                    raise RuntimeError(f"hash collision or corruption at {dest}")
        finally:
            if tmp_name and os.path.exists(tmp_name):
                os.unlink(tmp_name)

        rel = str(dest.relative_to(self.root))
        return EvidenceMeta(
            evidence_id=new_id("ev"),
            kind=kind,
            source_tool=source_tool,
            collected_at=utc_now(),
            sha256=digest,
            relative_path=rel,
            media_type=media_type,
            run_id=run_id,
            finding_ids=list(finding_ids or []),
            metadata=meta_dict,
        )

    @_require_vault_open
    def verify(self, meta: EvidenceMeta) -> bool:
        path = self.root / meta.relative_path
        if not path.is_file():
            return False
        return self.sha256_file(path) == meta.sha256

    @_require_vault_open
    def read_bytes(self, meta: EvidenceMeta) -> bytes:
        if not self.verify(meta):
            raise RuntimeError(f"evidence integrity failure: {meta.evidence_id}")
        return (self.root / meta.relative_path).read_bytes()


_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}


def _redact_http_headers(message: dict[str, Any]) -> dict[str, Any]:
    headers = message.get("headers")
    if isinstance(headers, dict):
        redacted = {}
        for k, v in headers.items():
            if str(k).lower() in _SENSITIVE_HEADERS:
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = v
        message = dict(message)
        message["headers"] = redacted
    return message
