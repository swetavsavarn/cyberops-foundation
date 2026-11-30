"""SQLite-backed foundation store with migrations, scope, approvals, audit."""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Literal, Optional, TypeVar

from .approvals import (
    ApprovalError,
    ApprovalGrant,
    ApprovalRecord,
    ApprovalStore,
    VerifiedApproval,
    compute_action_fingerprint,
)
from .confirmation import (
    PURPOSE_APPROVAL,
    PURPOSE_FINDING,
    ConfirmationEvent,
    _issuance_payload,
    allow_test_ceremony,
    validate_confirmation_fields,
    validate_human_operator_claim,
    verify_confirmation_issuance,
)
from .key_lifecycle import CatalogOutcome, KeyCatalogResult, KeyLifecycle, KeyMeta
from .schema import (
    Finding,
    FindingStatus,
    EvidenceMeta,
    new_id,
    transition_status,
    utc_now,
    _parse_dt,
)
from .scope_exceptions import (
    ConfirmationError,
    KeyLifecycleError,
    ScopeConfigError,
    StoreClosedError,
)
from .scope_loader import load_scope_dict
from .scope_schema import EvaluateRequest, PolicyDecision, PolicyDecisionType, ScopeConfig
from .scope_evaluator import evaluate as scope_evaluate
from .store_lock import acquire_exclusive_root_lock, release_exclusive_root_lock
from .vault import EvidenceVault, VaultLifecycle

_INGEST_STATUSES = {FindingStatus.OBSERVED, FindingStatus.SUSPECTED}

_F = TypeVar("_F", bound=Callable[..., Any])


def _require_open(method: _F) -> _F:
    """Reject public API use after close / failed constructor."""

    @functools.wraps(method)
    def wrapped(self: "FoundationStore", *args: Any, **kwargs: Any) -> Any:
        self._ensure_open()
        return method(self, *args, **kwargs)

    return wrapped  # type: ignore[return-value]


def _seal_confirmation_event(event: ConfirmationEvent, key: bytes) -> ConfirmationEvent:
    """Store-private issuance MAC. Not exported as a public confirmation API."""
    if len(key) < 32:
        raise ConfirmationError("issuance key too short")
    event.issuance_mac = hmac.new(key, _issuance_payload(event), hashlib.sha256).hexdigest()
    return event


class FoundationStore:
    def __init__(self, root: Path | str, hmac_key_path: Optional[Path | str] = None):
        # hmac_key_path retained for API compat but ignored; keys live under keys/hmac/
        del hmac_key_path
        self.root = Path(root).expanduser().resolve()
        self.db_dir = self.root / "db"
        self.db_path = self.db_dir / "foundation.sqlite3"
        self.evidence_root = self.root / "evidence"
        self._lock = threading.RLock()
        self._lock_fd: Optional[int] = None
        self._closed = False
        self._conn: Optional[sqlite3.Connection] = None
        self._approvals: Optional[ApprovalStore] = None
        self._keys: Optional[KeyLifecycle] = None
        self._vault_lifecycle: Optional[VaultLifecycle] = None
        # Same EvidenceVault instance for the store lifetime; close() seals its
        # lifecycle gate so held references raise StoreClosedError (not None).
        self.vault: Optional[EvidenceVault] = None

        try:
            os.makedirs(self.root, exist_ok=True)
            os.chmod(self.root, 0o700)
        except OSError:
            pass

        # Exclusive OS lock BEFORE sqlite or key-lifecycle mutation.
        self._lock_fd = acquire_exclusive_root_lock(self.root)
        try:
            self.db_dir.mkdir(parents=True, exist_ok=True)
            self.evidence_root.mkdir(parents=True, exist_ok=True)
            self._vault_lifecycle = VaultLifecycle()
            self.vault = EvidenceVault(
                self.evidence_root, lifecycle=self._vault_lifecycle
            )
            self._keys = KeyLifecycle(self.root, audit=self._audit_unlocked)
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._migrate()
            with self._lock:
                self._sync_hmac_catalog_to_filesystem()
        except BaseException:
            self._abort_constructor()
            raise

    def __enter__(self) -> "FoundationStore":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed or self._conn is None or self._keys is None:
            raise StoreClosedError("FoundationStore is closed")

    def _invalidate_vault(self) -> None:
        """Seal vault gate so all references (including held ones) are unusable."""
        gate = self._vault_lifecycle
        self._vault_lifecycle = None
        if gate is not None:
            gate.close()

    def _abort_constructor(self) -> None:
        """Release sqlite + flock after a failed __init__. Do not unlink the lock file."""
        self._closed = True
        self._keys = None
        self._approvals = None
        self._invalidate_vault()
        # Keep self.vault object so attribute access does not AttributeError;
        # instance methods raise StoreClosedError via the sealed gate.
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        fd = self._lock_fd
        self._lock_fd = None
        release_exclusive_root_lock(fd)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            # Drop KeyLifecycle so closed objects cannot mutate key files.
            self._keys = None
            self._approvals = None
            self._invalidate_vault()
            conn = self._conn
            self._conn = None
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            fd = self._lock_fd
            self._lock_fd = None
        release_exclusive_root_lock(fd)

    def _audit_unlocked(self, event_type: str, entity_type: str, entity_id: str, details=None):
        # Used by KeyLifecycle before lock re-entry; safe under caller lock or autocommit
        self._ensure_open()
        self._conn.execute(
            "INSERT INTO audit_events(ts, event_type, entity_type, entity_id, details_json) "
            "VALUES (?,?,?,?,?)",
            (
                utc_now().isoformat(),
                event_type,
                entity_type,
                entity_id,
                json.dumps(details or {}, sort_keys=True),
            ),
        )

    def _migrate(self) -> None:
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, name TEXT NOT NULL)"
            )
            applied = {
                r["version"]
                for r in self._conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            migrations_dir = Path(__file__).parent / "migrations"
            for path in sorted(migrations_dir.glob("*.sql")):
                ver = int(path.name.split("_", 1)[0])
                if ver in applied:
                    continue
                self._conn.executescript(path.read_text(encoding="utf-8"))
                self._conn.execute(
                    "INSERT INTO schema_migrations(version, applied_at, name) VALUES (?,?,?)",
                    (ver, utc_now().isoformat(), path.name),
                )

    @_require_open
    def audit(
        self,
        event_type: str,
        entity_type: str,
        entity_id: str,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        with self._lock:
            self._audit_unlocked(event_type, entity_type, entity_id, details)

    # --- Keys / approvals ---

    def _sync_hmac_catalog_to_filesystem(self) -> None:
        """
        Align hmac_keys with the filesystem current pointer.

        Filesystem ``current`` is the source of truth for which key may sign.
        Validates key_id, file presence, minimum length (≥32 bytes), and
        non-revoked status before the store is usable. Never generates a
        replacement key. Catalog-only keys are never promoted to current.
        Caller must hold self._lock. Not a single FS+SQLite atomic transaction.
        """
        assert self._keys is not None and self._conn is not None
        ptr = self._keys.current_ptr
        rows = self._conn.execute("SELECT key_id, status FROM hmac_keys").fetchall()
        catalog = {str(r["key_id"]): str(r["status"]) for r in rows}
        if not ptr.exists():
            if catalog:
                raise KeyLifecycleError(
                    "hmac_keys catalog exists but current key pointer is missing"
                )
            return
        current_id = ptr.read_text(encoding="utf-8").strip()
        if not current_id:
            raise KeyLifecycleError("current key pointer is empty")
        # Full material validation (id format, file exists, length ≥ 32)
        try:
            meta, _material = self._keys._load_key_material(current_id)
        except KeyLifecycleError as exc:
            raise KeyLifecycleError(f"current key invalid: {exc}") from exc
        if meta.status == "revoked" or self._keys.is_revoked(current_id):
            raise KeyLifecycleError(
                f"current key is revoked; refuse to treat as active: {current_id}"
            )
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for kid, status in catalog.items():
                if kid == current_id:
                    continue
                if self._keys.is_revoked(kid):
                    if status != "revoked":
                        self._conn.execute(
                            "UPDATE hmac_keys SET status=? WHERE key_id=?",
                            ("revoked", kid),
                        )
                elif status == "active":
                    self._conn.execute(
                        "UPDATE hmac_keys SET status=? WHERE key_id=?",
                        ("retired", kid),
                    )
            if current_id in catalog:
                self._conn.execute(
                    "UPDATE hmac_keys SET status=? WHERE key_id=?",
                    ("active", current_id),
                )
            else:
                self._conn.execute(
                    "INSERT INTO hmac_keys(key_id, status, path_rel, created_at) "
                    "VALUES (?,?,?,?)",
                    (meta.key_id, "active", meta.path_rel, meta.created_at.isoformat()),
                )
            self._conn.execute("COMMIT")
        except Exception:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def _apply_hmac_catalog(self, statements: list[tuple[str, tuple]]) -> CatalogOutcome:
        """
        Apply hmac_keys DML.

        Returns:
          ``committed`` — SQLite transaction succeeded.
          ``recovered`` — SQLite failed; catalog was reconciled to filesystem
          current. The filesystem side of the preceding key op remains; this
          does **not** mean the original SQLite write succeeded.
        On unrecoverable reconciliation failure: closes the store (fail closed)
        and raises KeyLifecycleError.
        """
        assert self._conn is not None
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            for sql, params in statements:
                self._conn.execute(sql, params)
            self._conn.execute("COMMIT")
            return "committed"
        except Exception:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                self._sync_hmac_catalog_to_filesystem()
            except Exception as sync_exc:
                try:
                    self.close()
                except Exception:
                    pass
                raise KeyLifecycleError(
                    "hmac catalog reconciliation failed; store closed"
                ) from sync_exc
            return "recovered"

    def _lifecycle_result(self, meta: KeyMeta, outcome: CatalogOutcome, *, op: str) -> KeyCatalogResult:
        """Build result; audit recovered catalog path explicitly (not a silent commit)."""
        if outcome == "recovered":
            self._audit_unlocked(
                "key_catalog_recovered",
                "hmac_key",
                meta.key_id,
                {"op": op, "catalog_outcome": "recovered"},
            )
        return KeyCatalogResult(meta=meta, catalog_outcome=outcome)

    @_require_open
    def initialize_keys(self) -> KeyCatalogResult:
        """
        Initialize first HMAC key. Filesystem first, then catalog.

        Returns KeyCatalogResult. ``catalog_outcome=="recovered"`` means the
        SQLite write failed and the catalog was reconciled to FS — not a normal
        DB commit. Unrecoverable reconciliation closes the store and raises.
        """
        with self._lock:
            meta = self._keys.initialize_keys()
            self._invalidate_approval_cache()
            outcome = self._apply_hmac_catalog(
                [
                    (
                        "INSERT INTO hmac_keys(key_id, status, path_rel, created_at) "
                        "VALUES (?,?,?,?)",
                        (meta.key_id, "active", meta.path_rel, meta.created_at.isoformat()),
                    )
                ]
            )
            return self._lifecycle_result(meta, outcome, op="initialize")

    @_require_open
    def rotate_keys(self) -> KeyCatalogResult:
        """
        Rotate current HMAC key.

        Filesystem pointer is updated first, then hmac_keys. Returns
        KeyCatalogResult; ``recovered`` is not an ordinary catalog commit.
        FS+DB are not one atomic transaction.
        """
        with self._lock:
            old_meta = self._keys.get_current_meta()
            meta = self._keys.rotate()
            self._invalidate_approval_cache()
            outcome = self._apply_hmac_catalog(
                [
                    (
                        "UPDATE hmac_keys SET status=? WHERE key_id=?",
                        ("retired", old_meta.key_id),
                    ),
                    (
                        "INSERT INTO hmac_keys(key_id, status, path_rel, created_at) "
                        "VALUES (?,?,?,?)",
                        (meta.key_id, "active", meta.path_rel, meta.created_at.isoformat()),
                    ),
                ]
            )
            return self._lifecycle_result(meta, outcome, op="rotate")

    @_require_open
    def revoke_key(self, key_id: str) -> CatalogOutcome:
        """
        Revoke a key (sidecar + catalog). Returns catalog outcome
        (``committed`` or ``recovered``). Signing/verify fail closed via sidecar.
        """
        with self._lock:
            self._keys.revoke(key_id)
            self._invalidate_approval_cache()
            outcome = self._apply_hmac_catalog(
                [
                    (
                        "UPDATE hmac_keys SET status=? WHERE key_id=?",
                        ("revoked", key_id),
                    )
                ]
            )
            if outcome == "recovered":
                self._audit_unlocked(
                    "key_catalog_recovered",
                    "hmac_key",
                    key_id,
                    {"op": "revoke", "catalog_outcome": "recovered"},
                )
            return outcome

    @_require_open
    def get_current_key_meta(self) -> KeyMeta:
        with self._lock:
            return self._keys.get_current_meta()

    @_require_open
    def get_key_meta(self, key_id: str) -> KeyMeta:
        with self._lock:
            return self._keys.get_meta(key_id)

    @_require_open
    def is_key_revoked(self, key_id: str) -> bool:
        with self._lock:
            return self._keys.is_revoked(key_id)

    @_require_open
    def recover_key_from_backup(
        self,
        key_id: str,
        key_bytes: bytes,
        *,
        set_current: bool = False,
        confirm: Literal[True],
        operator_claim: str,
    ) -> KeyCatalogResult:
        """
        Privileged key restore. confirm=True and CYBEROPS_ALLOW_KEY_RECOVERY=1 are
        misuse/accidental-operation controls — not authentication against hostile
        in-process code. Never returns key bytes.

        Returns KeyCatalogResult (``committed`` or ``recovered`` catalog path).
        """
        if confirm is not True:
            raise KeyLifecycleError("recovery requires confirm=True")
        if os.environ.get("CYBEROPS_ALLOW_KEY_RECOVERY") != "1":
            raise KeyLifecycleError(
                "key recovery requires CYBEROPS_ALLOW_KEY_RECOVERY=1 "
                "(misuse gate, not authentication)"
            )
        claim = validate_human_operator_claim(operator_claim)
        with self._lock:
            try:
                meta = self._keys.recover_from_backup(
                    key_id, key_bytes, set_current=set_current
                )
            except KeyLifecycleError:
                raise
            except Exception as exc:
                raise KeyLifecycleError("key recovery failed") from exc
            if set_current:
                self._invalidate_approval_cache()
            outcome = self._apply_hmac_catalog(
                [
                    (
                        "INSERT OR IGNORE INTO hmac_keys(key_id, status, path_rel, created_at) "
                        "VALUES (?,?,?,?)",
                        (meta.key_id, "active", meta.path_rel, meta.created_at.isoformat()),
                    )
                ]
            )
            # Sync aligns *current* only. Non-current recover needs an explicit
            # catalog row after a recovered (reconcile) path.
            try:
                if outcome == "recovered":
                    self._conn.execute(
                        "INSERT OR IGNORE INTO hmac_keys(key_id, status, path_rel, created_at) "
                        "VALUES (?,?,?,?)",
                        (
                            meta.key_id,
                            "active",
                            meta.path_rel,
                            meta.created_at.isoformat(),
                        ),
                    )
                if set_current:
                    self._sync_hmac_catalog_to_filesystem()
            except Exception as sync_exc:
                try:
                    self.close()
                except Exception:
                    pass
                raise KeyLifecycleError(
                    "hmac catalog reconciliation failed; store closed"
                ) from sync_exc
            result = self._lifecycle_result(meta, outcome, op="recover")
        self.audit(
            "key_recovered",
            "hmac_key",
            meta.key_id,
            {
                "set_current": set_current,
                "operator_claim": claim,
                "catalog_outcome": result.catalog_outcome,
            },
        )
        return result

    def _invalidate_approval_cache(self) -> None:
        """Clear cached signer. Callers must hold self._lock when mutating key currency."""
        self._approvals = None

    def _approval_store(self) -> ApprovalStore:
        """Internal current signer; never expose .key to callers. Prefer holding _lock."""
        meta, key = self._keys._load_current_material()
        if self._keys.is_revoked(meta.key_id) or meta.status == "revoked":
            self._invalidate_approval_cache()
            raise KeyLifecycleError("current key is revoked")
        if self._approvals is None or self._approvals.key_id != meta.key_id:
            self._approvals = ApprovalStore(key=key, key_id=meta.key_id)
        return self._approvals

    def _assert_issuance_key_current_unlocked(self, key_id: str) -> tuple[KeyMeta, bytes]:
        """
        Under self._lock: issuance key must still be the current, non-revoked key.
        Rejects events sealed before a concurrent rotate/revoke.
        """
        try:
            current_meta, _ = self._keys._load_current_material()
        except KeyLifecycleError as exc:
            raise ConfirmationError(f"current issuance key unavailable: {exc}") from exc
        if key_id != current_meta.key_id:
            raise ConfirmationError(
                "issuance key is no longer current "
                "(key rotated during confirmation ceremony)"
            )
        if self._keys.is_revoked(key_id) or current_meta.status == "revoked":
            raise ConfirmationError("issuance key has been revoked")
        try:
            meta, key = self._keys._load_key_material(key_id)
        except KeyLifecycleError as exc:
            raise ConfirmationError(f"unknown issuance key: {exc}") from exc
        if meta.status == "revoked":
            raise ConfirmationError("issuance key has been revoked")
        return meta, key

    @_require_open
    def issue_confirmation_event(
        self,
        ceremony: Any,
        *,
        purpose: str,
        subject_fingerprint: str,
        action_fingerprint: str,
        scope_hash: str,
        operator_claim: str,
        ttl_seconds: int = 600,
    ) -> ConfirmationEvent:
        """
        Trusted issuance: store owns nonce/challenge; ceremony only returns typed text.
        Challenge-response confirms the specific challenge — not authenticated identity.

        The interactive ceremony runs without holding FoundationStore._lock so rotation
        and other store operations are not blocked. Persistence re-checks under the
        lock that the issuance key is still current; rotation during the ceremony
        fails closed without persisting.
        """
        meta, key = self._keys._load_current_material()
        if self._keys.is_revoked(meta.key_id) or meta.status == "revoked":
            raise KeyLifecycleError("current key is revoked")
        is_test = bool(getattr(ceremony, "is_test_ceremony", False))
        if is_test and not allow_test_ceremony():
            raise ConfirmationError(
                "test confirmation events require CYBEROPS_ALLOW_TEST_CONFIRMATION=1"
            )
        claim = validate_confirmation_fields(
            purpose=purpose,
            subject_fingerprint=subject_fingerprint,
            operator_claim=operator_claim,
            action_fingerprint=action_fingerprint,
            scope_hash=scope_hash,
            key_id_at_issue=meta.key_id,
            is_test_ceremony=is_test,
        )
        if not hasattr(ceremony, "prompt_confirmation"):
            raise ConfirmationError(
                "ceremony must implement prompt_confirmation(challenge=...); "
                "pre-built ConfirmationEvent results are not accepted"
            )
        nonce = secrets.token_hex(16)
        challenge = f"CONFIRMED:{nonce}"
        # Ceremony intentionally unlocked — do not block rotate/revoke on operator I/O.
        typed = ceremony.prompt_confirmation(
            challenge=challenge,
            purpose=purpose,
            subject_fingerprint=subject_fingerprint,
            action_fingerprint=action_fingerprint,
            operator_claim=claim,
        )
        if typed is None or not hmac.compare_digest(str(typed), challenge):
            raise ConfirmationError("confirmation challenge failed")
        now = utc_now()
        expires_at = now + timedelta(seconds=ttl_seconds)
        # Recheck expiry immediately before persistence (after ceremony response)
        if utc_now() > expires_at:
            raise ConfirmationError("confirmation event expired")
        event = ConfirmationEvent(
            event_id=new_id("cev"),
            nonce_hash=hashlib.sha256(nonce.encode("utf-8")).hexdigest(),
            action_fingerprint=action_fingerprint,
            scope_hash=scope_hash,
            operator_claim=claim,
            created_at=now,
            expires_at=expires_at,
            key_id_at_issue=meta.key_id,
            status="pending",
            purpose=purpose,
            subject_fingerprint=subject_fingerprint,
            is_test_ceremony=is_test,
            issuance_mac="",
        )
        _seal_confirmation_event(event, key)
        return self.save_confirmation_event(event)

    @_require_open
    def save_confirmation_event(self, event: ConfirmationEvent) -> ConfirmationEvent:
        validate_confirmation_fields(
            purpose=event.purpose,
            subject_fingerprint=event.subject_fingerprint,
            operator_claim=event.operator_claim,
            action_fingerprint=event.action_fingerprint,
            scope_hash=event.scope_hash,
            key_id_at_issue=event.key_id_at_issue,
            is_test_ceremony=event.is_test_ceremony,
        )
        if event.status != "pending":
            raise ConfirmationError("can only persist pending confirmation events")
        if utc_now() > event.expires_at:
            raise ConfirmationError("confirmation event expired")
        with self._lock:
            # Under lock vs rotate_keys: key must still be current and not revoked.
            _meta, key = self._assert_issuance_key_current_unlocked(event.key_id_at_issue)
            verify_confirmation_issuance(event, key)
            self._conn.execute(
                "INSERT INTO confirmation_events("
                "event_id, nonce_hash, action_fingerprint, scope_hash, operator_claim, "
                "created_at, expires_at, key_id_at_issue, status, consumed_at, approval_id, "
                "failure_reason, is_test_ceremony, payload_json, purpose, subject_fingerprint) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    event.event_id,
                    event.nonce_hash,
                    event.action_fingerprint,
                    event.scope_hash,
                    event.operator_claim,
                    event.created_at.isoformat(),
                    event.expires_at.isoformat(),
                    event.key_id_at_issue,
                    event.status,
                    None,
                    None,
                    None,
                    1 if event.is_test_ceremony else 0,
                    json.dumps(event.to_dict(), sort_keys=True),
                    event.purpose,
                    event.subject_fingerprint,
                ),
            )
        self.audit("confirmation_created", "confirmation", event.event_id, {
            "purpose": event.purpose,
            "is_test_ceremony": event.is_test_ceremony,
        })
        return event

    @_require_open
    def get_confirmation_event(self, event_id: str) -> Optional[ConfirmationEvent]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM confirmation_events WHERE event_id=?",
                (event_id,),
            ).fetchone()
        if not row:
            return None
        d = json.loads(row["payload_json"])
        return ConfirmationEvent(
            event_id=d["event_id"],
            nonce_hash=d["nonce_hash"],
            action_fingerprint=d["action_fingerprint"],
            scope_hash=d["scope_hash"],
            operator_claim=d["operator_claim"],
            created_at=_parse_dt(d["created_at"]),
            expires_at=_parse_dt(d["expires_at"]),
            key_id_at_issue=d["key_id_at_issue"],
            status=d["status"],
            purpose=str(d.get("purpose") or PURPOSE_APPROVAL),
            subject_fingerprint=str(d.get("subject_fingerprint") or d.get("action_fingerprint") or ""),
            consumed_at=_parse_dt(d["consumed_at"]) if d.get("consumed_at") else None,
            approval_id=d.get("approval_id"),
            failure_reason=d.get("failure_reason"),
            is_test_ceremony=bool(d.get("is_test_ceremony")),
            issuance_mac=str(d.get("issuance_mac") or ""),
        )

    @_require_open
    def create_approval_from_event(
        self,
        event_id: str,
        *,
        action: dict[str, Any],
        scope_hash: str,
        ttl_seconds: Optional[int] = 86400,
        allow_test_event: bool = False,
    ) -> ApprovalRecord:
        """Atomically consume an approval_creation event and insert a signed approval."""
        record: Optional[ApprovalRecord] = None
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT payload_json, status FROM confirmation_events WHERE event_id=?",
                    (event_id,),
                ).fetchone()
                if not row:
                    raise ConfirmationError("confirmation event not found")
                event = self._event_from_payload(json.loads(row["payload_json"]))
                if event.status != "pending":
                    raise ConfirmationError("confirmation event already used or not pending")
                if event.purpose != PURPOSE_APPROVAL:
                    raise ConfirmationError("confirmation event purpose is not approval_creation")
                subj = compute_action_fingerprint(action)
                if event.subject_fingerprint != subj or event.action_fingerprint != subj:
                    raise ConfirmationError("confirmation event subject/action fingerprint mismatch")
                if utc_now() > event.expires_at:
                    raise ConfirmationError("confirmation event expired")
                try:
                    _imeta, ikey = self._keys._load_key_material(event.key_id_at_issue)
                except KeyLifecycleError as exc:
                    raise ConfirmationError(f"unknown issuance key: {exc}") from exc
                if self._keys.is_revoked(event.key_id_at_issue):
                    raise ConfirmationError("issuance key has been revoked")
                verify_confirmation_issuance(event, ikey)

                store = self._approval_store()
                record = store.create_from_confirmation_event(
                    event=event,
                    action=action,
                    scope_hash=scope_hash,
                    ttl_seconds=ttl_seconds,
                    allow_test_event=allow_test_event,
                )

                now_iso = utc_now().isoformat()
                payload = {
                    **event.to_dict(),
                    "status": "consumed",
                    "approval_id": record.approval_id,
                    "consumed_at": now_iso,
                }
                cur = self._conn.execute(
                    "UPDATE confirmation_events SET status='consumed', consumed_at=?, "
                    "approval_id=?, payload_json=? WHERE event_id=? AND status='pending'",
                    (now_iso, record.approval_id, json.dumps(payload, sort_keys=True), event_id),
                )
                if cur.rowcount != 1:
                    raise ConfirmationError("confirmation event consume race")

                self._conn.execute(
                    "INSERT INTO approvals(approval_id, action_fingerprint, scope_hash, "
                    "payload_json, approved_at, expires_at, revoked) VALUES (?,?,?,?,?,?,?)",
                    (
                        record.approval_id,
                        record.action_fingerprint,
                        record.scope_hash,
                        json.dumps(record.to_dict(), sort_keys=True),
                        record.approved_at.isoformat(),
                        record.expires_at.isoformat() if record.expires_at else None,
                        0,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                self.audit("confirmation_consume_failed", "confirmation", event_id, {})
                raise

        assert record is not None
        self.audit("confirmation_consumed", "confirmation", event_id, {
            "approval_id": record.approval_id,
            "purpose": PURPOSE_APPROVAL,
        })
        self.audit("approval_created", "approval", record.approval_id, {
            "operator_identity": record.operator_identity,
            "confirmation_event_id": event_id,
        })
        return record

    def _event_from_payload(self, d: dict[str, Any]) -> ConfirmationEvent:
        return ConfirmationEvent(
            event_id=d["event_id"],
            nonce_hash=d["nonce_hash"],
            action_fingerprint=d["action_fingerprint"],
            scope_hash=d["scope_hash"],
            operator_claim=d["operator_claim"],
            created_at=_parse_dt(d["created_at"]),
            expires_at=_parse_dt(d["expires_at"]),
            key_id_at_issue=d["key_id_at_issue"],
            status=d["status"],
            purpose=str(d.get("purpose") or PURPOSE_APPROVAL),
            subject_fingerprint=str(d.get("subject_fingerprint") or ""),
            consumed_at=_parse_dt(d["consumed_at"]) if d.get("consumed_at") else None,
            approval_id=d.get("approval_id"),
            failure_reason=d.get("failure_reason"),
            is_test_ceremony=bool(d.get("is_test_ceremony")),
            issuance_mac=str(d.get("issuance_mac") or ""),
        )

    @_require_open
    def get_approval(self, approval_id: str) -> Optional[ApprovalRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        if not row:
            return None
        return ApprovalRecord.from_dict(json.loads(row["payload_json"]))

    @_require_open
    def revoke_approval(self, approval_id: str) -> ApprovalRecord:
        with self._lock:
            record = self.get_approval(approval_id)
            if not record:
                raise KeyError(approval_id)
            _meta, key = self._keys._load_key_material(record.key_id)
            store = ApprovalStore(key=key, key_id=record.key_id)
            record = store.revoke(record)
            self._conn.execute(
                "UPDATE approvals SET payload_json=?, revoked=1 WHERE approval_id=?",
                (json.dumps(record.to_dict(), sort_keys=True), approval_id),
            )
        self.audit("approval_revoked", "approval", approval_id, {})
        return record

    @_require_open
    def validate_approval_for_action(
        self,
        approval_id: str,
        *,
        action: dict[str, Any],
        scope_config: Optional[dict[str, Any]] = None,
        scope_hash: Optional[str] = None,
        now: Optional[Any] = None,
    ) -> ApprovalRecord:
        """Cryptographic verification via key_id. Returns the record if valid."""
        self.verify_approval(approval_id, action=action, scope_config=scope_config,
                             scope_hash=scope_hash, now=now)
        record = self.get_approval(approval_id)
        assert record is not None
        return record

    @_require_open
    def verify_approval(
        self,
        approval_id: str,
        *,
        action: dict[str, Any],
        scope_config: Optional[dict[str, Any]] = None,
        scope_hash: Optional[str] = None,
        now: Optional[Any] = None,
    ) -> VerifiedApproval:
        """
        Cryptographic verification against explicit `now` (or wall clock if omitted).
        Returns VerifiedApproval for audit only — NOT accepted by evaluate for ALLOW.
        Prefer create_approval_grant for evaluation.
        """
        record = self._verify_approval_record(
            approval_id,
            action=action,
            scope_config=scope_config,
            scope_hash=scope_hash,
            now=now,
        )
        vap = VerifiedApproval(
            approval_id=record.approval_id,
            action_fingerprint=record.action_fingerprint,
            scope_hash=record.scope_hash,
            key_id=record.key_id,
            verified_at_iso=utc_now().isoformat(),
        )
        self.audit("approval_validated", "approval", approval_id, {
            "key_id": record.key_id,
        })
        return vap

    @_require_open
    def create_approval_grant(
        self,
        approval_id: str,
        *,
        action: dict[str, Any],
        evaluation_time: Any,
        scope_config: Optional[dict[str, Any]] = None,
        scope_hash: Optional[str] = None,
    ) -> ApprovalGrant:
        """
        Fresh verify (signature, expiry, revocation vs evaluation_time).

        Returns an audit receipt only — does not expose raw key bytes and cannot
        authorize public evaluate(). Use evaluate_and_record for authorization.
        """
        record = self._verify_approval_record(
            approval_id,
            action=action,
            scope_config=scope_config,
            scope_hash=scope_hash,
            now=evaluation_time,
        )
        sh = scope_hash
        if sh is None and scope_config is not None:
            from .approvals import compute_scope_hash

            sh = compute_scope_hash(scope_config)
        if sh is None:
            sh = record.scope_hash
        if evaluation_time.tzinfo is None:
            raise ApprovalError("evaluation_time must be timezone-aware")
        grant = ApprovalGrant(
            approval_id=record.approval_id,
            action_fingerprint=record.action_fingerprint,
            scope_hash=sh,
            key_id=record.key_id,
            evaluation_time_iso=evaluation_time.isoformat(),
            approval_expires_at_iso=record.expires_at.isoformat() if record.expires_at else None,
            mac="",  # not an authorizing seal; public evaluate ignores grants
        )
        self.audit("approval_grant_created", "approval", approval_id, {
            "key_id": record.key_id,
            "evaluation_time": evaluation_time.isoformat(),
        })
        return grant

    @_require_open
    def authorize_approval_for_request(
        self,
        approval_id: str,
        *,
        action: dict[str, Any],
        evaluation_time: Any,
        scope_hash: str,
    ) -> ApprovalRecord:
        """Trusted authorization: persisted approval + crypto + expiry + revocation."""
        record = self._verify_approval_record(
            approval_id,
            action=action,
            scope_hash=scope_hash,
            now=evaluation_time,
        )
        if record.scope_hash != scope_hash:
            raise ApprovalError("scope hash mismatch")
        if compute_action_fingerprint(action) != record.action_fingerprint:
            raise ApprovalError("action fingerprint mismatch")
        return record

    def _verify_approval_record(
        self,
        approval_id: str,
        *,
        action: dict[str, Any],
        scope_config: Optional[dict[str, Any]] = None,
        scope_hash: Optional[str] = None,
        now: Optional[Any] = None,
    ) -> ApprovalRecord:
        with self._lock:
            record = self.get_approval(approval_id)
            if not record:
                raise ApprovalError("approval not found")
            if not record.key_id:
                raise ApprovalError("approval missing key_id")
            if record.revoked:
                raise ApprovalError("approval has been revoked")
            if self._keys.is_revoked(record.key_id):
                raise ApprovalError("signing key has been revoked")
            try:
                meta, key = self._keys._load_key_material(record.key_id)
            except KeyLifecycleError as exc:
                raise ApprovalError(f"unknown or unavailable key_id: {exc}") from exc
            if meta.status == "revoked":
                raise ApprovalError("signing key has been revoked")
            store = ApprovalStore(key=key, key_id=record.key_id)
            store.verify(
                record,
                action=action,
                scope_config=scope_config,
                scope_hash=scope_hash,
                now=now,
                key=key,
                key_revoked=False,
            )
            # Do not return key bytes — keep material local to verify.
            return record

    # --- Scope configs ---

    @_require_open
    def save_scope_draft(self, config: ScopeConfig) -> str:
        config_id = new_id("scfg")
        with self._lock:
            self._conn.execute(
                "INSERT INTO scope_configs(config_id, engagement_id, config_version, config_hash, "
                "payload_json, status, created_at) VALUES (?,?,?,?,?,?,?)",
                (
                    config_id,
                    config.engagement_id,
                    config.config_version,
                    config.config_hash,
                    json.dumps(config.raw_canonical, sort_keys=True),
                    "draft",
                    utc_now().isoformat(),
                ),
            )
        self.audit("scope_config_created", "scope_config", config_id, {
            "config_hash": config.config_hash,
            "status": "draft",
        })
        return config_id

    @_require_open
    def activate_scope_config(self, config_id: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT engagement_id, payload_json FROM scope_configs WHERE config_id=?",
                    (config_id,),
                ).fetchone()
                if not row:
                    raise ScopeConfigError("unknown config_id")
                eng = row["engagement_id"]
                now = utc_now().isoformat()
                self._conn.execute(
                    "UPDATE scope_configs SET status='inactive', deactivated_at=? "
                    "WHERE engagement_id=? AND status='active'",
                    (now, eng),
                )
                self._conn.execute(
                    "UPDATE scope_configs SET status='active', activated_at=? WHERE config_id=?",
                    (now, config_id),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        self.audit("scope_config_activated", "scope_config", config_id, {})

    @_require_open
    def get_active_scope_config(self, engagement_id: str) -> Optional[ScopeConfig]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM scope_configs WHERE engagement_id=? AND status='active' "
                "ORDER BY activated_at DESC LIMIT 1",
                (engagement_id,),
            ).fetchone()
        if not row:
            return None
        return load_scope_dict(json.loads(row["payload_json"]))

    @_require_open
    def evaluate_and_record(
        self, config: ScopeConfig, request: EvaluateRequest
    ) -> PolicyDecision:
        """
        Trusted evaluation: pure scope match, then optional approval authorization
        against the persisted approval (signature, key, expiry, revocation) using
        request.evaluation_time. Public evaluate() never performs this step.
        """
        # Pure scope decision without trusting caller approval artifacts
        scope_req = EvaluateRequest(
            target=request.target,
            policy_method=request.policy_method,
            http_method=request.http_method,
            action=request.action,
            evaluation_time=request.evaluation_time,
            redirect_hop=request.redirect_hop,
        )
        decision = scope_evaluate(config, scope_req)

        if decision.decision == PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL:
            aid = request.approval_id
            if not aid and request.approval_grant is not None:
                aid = getattr(request.approval_grant, "approval_id", None)
            if aid:
                try:
                    record = self.authorize_approval_for_request(
                        aid,
                        action=request.action,
                        evaluation_time=request.evaluation_time,
                        scope_hash=config.config_hash,
                    )
                    decision = PolicyDecision(
                        decision=PolicyDecisionType.ALLOW,
                        reason_code="in_scope_approved",
                        engagement_id=decision.engagement_id,
                        config_version=decision.config_version,
                        config_hash=decision.config_hash,
                        policy_method=decision.policy_method,
                        http_method=decision.http_method,
                        evaluation_time=decision.evaluation_time,
                        normalized_target=decision.normalized_target,
                        matched_rule_id=decision.matched_rule_id,
                        specificity=decision.specificity,
                        approval_id=record.approval_id,
                        constraints=decision.constraints,
                        path_applicable_endpoint_ids=decision.path_applicable_endpoint_ids,
                        broader_inclusion_suppressed=decision.broader_inclusion_suppressed,
                    )
                except ApprovalError:
                    decision = PolicyDecision(
                        decision=PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL,
                        reason_code="approval_unverified",
                        engagement_id=decision.engagement_id,
                        config_version=decision.config_version,
                        config_hash=decision.config_hash,
                        policy_method=decision.policy_method,
                        http_method=decision.http_method,
                        evaluation_time=decision.evaluation_time,
                        normalized_target=decision.normalized_target,
                        matched_rule_id=decision.matched_rule_id,
                        specificity=decision.specificity,
                        constraints=decision.constraints,
                        path_applicable_endpoint_ids=decision.path_applicable_endpoint_ids,
                        broader_inclusion_suppressed=decision.broader_inclusion_suppressed,
                    )

        did = new_id("dec")
        decision.decision_id = did
        decision.recorded_at = utc_now()
        with self._lock:
            self._conn.execute(
                "INSERT INTO scope_decisions(decision_id, ts, evaluation_time, decision, "
                "reason_code, config_hash, payload_json) VALUES (?,?,?,?,?,?,?)",
                (
                    did,
                    decision.recorded_at.isoformat(),
                    request.evaluation_time.isoformat(),
                    decision.decision.value,
                    decision.reason_code,
                    config.config_hash,
                    json.dumps(decision.deterministic_dict(), sort_keys=True),
                ),
            )
        self.audit("scope_decision", "scope_decision", did, {
            "decision": decision.decision.value,
            "reason_code": decision.reason_code,
        })
        return decision

    # --- Findings ---

    @_require_open
    def upsert_finding(self, finding: Finding) -> Finding:
        """Ingest path: only observed/suspected; refuse merge into closed statuses."""
        finding.validate()
        if finding.status not in _INGEST_STATUSES:
            raise ValueError(
                "ingest/upsert only allows observed|suspected; use transition_finding"
            )
        if finding.confirmed_by_operator:
            raise ValueError("ingest cannot set confirmed_by_operator")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT finding_id, payload_json, status FROM findings "
                    "WHERE canonical_key = ? AND status != ? LIMIT 1",
                    (finding.canonical_key, FindingStatus.DUPLICATE.value),
                ).fetchone()
                if row is None:
                    self._insert_finding_row(finding)
                    self._conn.execute("COMMIT")
                    created = True
                    existing = finding
                else:
                    existing = Finding.from_dict(json.loads(row["payload_json"]))
                    if existing.status in {
                        FindingStatus.REJECTED,
                        FindingStatus.CONFIRMED,
                    }:
                        self._conn.execute("ROLLBACK")
                        raise ValueError(
                            f"refusing merge into closed finding status={existing.status.value}"
                        )
                    merged_ids = list(dict.fromkeys(existing.evidence_ids + finding.evidence_ids))
                    existing.evidence_ids = merged_ids
                    existing.last_seen = utc_now()
                    existing.confidence = max(existing.confidence, finding.confidence)
                    if finding.description and not existing.description:
                        existing.description = finding.description
                    seen = {(e.entity_type, e.value) for e in existing.related_entities}
                    for ent in finding.related_entities:
                        key = (ent.entity_type, ent.value)
                        if key not in seen:
                            existing.related_entities.append(ent)
                            seen.add(key)
                    existing.validate()
                    self._update_finding_row(existing)
                    if finding.finding_id != existing.finding_id:
                        finding.status = FindingStatus.DUPLICATE
                        finding.duplicate_of = existing.finding_id
                        finding.validate()
                        self._insert_finding_row(finding)
                    self._conn.execute("COMMIT")
                    created = False
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

            if created:
                self.audit("finding_created", "finding", existing.finding_id, {
                    "status": existing.status.value,
                })
            else:
                self.audit("finding_deduplicated", "finding", existing.finding_id, {
                    "merged_from": finding.finding_id,
                })
            return existing

    @_require_open
    def transition_finding(
        self,
        finding_id: str,
        new_status: FindingStatus,
        *,
        confirmation_event_id: Optional[str] = None,
        operator_identity: Optional[str] = None,
    ) -> Finding:
        if new_status == FindingStatus.CONFIRMED:
            if not confirmation_event_id:
                raise ValueError("confirm requires confirmation_event_id")
            return self.confirm_finding(
                finding_id,
                confirmation_event_id=confirmation_event_id,
                operator_identity=operator_identity or "",
            )
        finding = self.get_finding(finding_id)
        if not finding:
            raise KeyError(finding_id)
        transition_status(finding, new_status, confirmed_by_operator=False)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._update_finding_row(finding)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        self.audit("finding_status_changed", "finding", finding_id, {
            "status": finding.status.value,
        })
        return finding

    @_require_open
    def confirm_finding(
        self,
        finding_id: str,
        *,
        operator_identity: str = "",
        confirmation_event_id: Optional[str] = None,
    ) -> Finding:
        """
        Atomically consume a finding_confirmation event and transition to CONFIRMED.
        Consumed/wrong-purpose/mismatched/expired events fail closed; ROLLBACK restores both.
        """
        if not confirmation_event_id:
            raise ValueError("confirm_finding requires confirmation_event_id")
        subject = compute_action_fingerprint({"confirm_finding": finding_id})

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                finding = self.get_finding(finding_id)
                if not finding:
                    raise KeyError(finding_id)

                row = self._conn.execute(
                    "SELECT payload_json FROM confirmation_events WHERE event_id=?",
                    (confirmation_event_id,),
                ).fetchone()
                if not row:
                    raise ConfirmationError("confirmation event not found")
                event = self._event_from_payload(json.loads(row["payload_json"]))
                if event.status != "pending":
                    raise ConfirmationError("confirmation event already used or not pending")
                if event.purpose != PURPOSE_FINDING:
                    raise ConfirmationError("confirmation event purpose is not finding_confirmation")
                if event.subject_fingerprint != subject:
                    raise ConfirmationError("confirmation event subject fingerprint mismatch")
                if utc_now() > event.expires_at:
                    raise ConfirmationError("confirmation event expired")
                if operator_identity and event.operator_claim != operator_identity:
                    raise ConfirmationError("operator claim mismatch")
                try:
                    _imeta, ikey = self._keys._load_key_material(event.key_id_at_issue)
                except KeyLifecycleError as exc:
                    raise ConfirmationError(f"unknown issuance key: {exc}") from exc
                if self._keys.is_revoked(event.key_id_at_issue):
                    raise ConfirmationError("issuance key has been revoked")
                verify_confirmation_issuance(event, ikey)
                # Test events are gated at persistence; consume still requires env for hygiene
                if event.is_test_ceremony:
                    from .confirmation import allow_test_ceremony
                    if not allow_test_ceremony():
                        raise ConfirmationError("test confirmation event not allowed")

                transition_status(finding, FindingStatus.CONFIRMED, confirmed_by_operator=True)
                self._update_finding_row(finding)

                now_iso = utc_now().isoformat()
                payload = {
                    **event.to_dict(),
                    "status": "consumed",
                    "consumed_at": now_iso,
                }
                cur = self._conn.execute(
                    "UPDATE confirmation_events SET status='consumed', consumed_at=?, "
                    "payload_json=? WHERE event_id=? AND status='pending'",
                    (now_iso, json.dumps(payload, sort_keys=True), confirmation_event_id),
                )
                if cur.rowcount != 1:
                    raise ConfirmationError("confirmation event consume race")

                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        self.audit("confirmation_consumed", "confirmation", confirmation_event_id, {
            "purpose": PURPOSE_FINDING,
            "finding_id": finding_id,
        })
        self.audit("finding_confirmed", "finding", finding_id, {
            "confirmation_event_id": confirmation_event_id,
            "operator_identity": operator_identity or event.operator_claim,
        })
        self.audit("finding_status_changed", "finding", finding_id, {
            "status": FindingStatus.CONFIRMED.value,
        })
        out = self.get_finding(finding_id)
        assert out is not None
        return out

    @_require_open
    def reopen_finding(self, finding_id: str) -> Finding:
        return self.transition_finding(finding_id, FindingStatus.OBSERVED)

    @_require_open
    def get_finding(self, finding_id: str) -> Optional[Finding]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        if not row:
            return None
        return Finding.from_dict(json.loads(row["payload_json"]))

    @_require_open
    def list_findings(self, status: Optional[FindingStatus] = None) -> list[Finding]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT payload_json FROM findings WHERE status = ?", (status.value,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT payload_json FROM findings").fetchall()
        return [Finding.from_dict(json.loads(r["payload_json"])) for r in rows]

    def _insert_finding_row(self, finding: Finding) -> None:
        self._conn.execute(
            "INSERT INTO findings(finding_id, canonical_key, status, payload_json, "
            "first_seen, last_seen, duplicate_of, confirmed_by_operator) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                finding.finding_id,
                finding.canonical_key,
                finding.status.value,
                json.dumps(finding.to_dict(), sort_keys=True),
                finding.first_seen.isoformat(),
                finding.last_seen.isoformat(),
                finding.duplicate_of,
                1 if finding.confirmed_by_operator else 0,
            ),
        )

    def _update_finding_row(self, finding: Finding) -> None:
        self._conn.execute(
            "UPDATE findings SET canonical_key=?, status=?, payload_json=?, "
            "first_seen=?, last_seen=?, duplicate_of=?, confirmed_by_operator=? "
            "WHERE finding_id=?",
            (
                finding.canonical_key,
                finding.status.value,
                json.dumps(finding.to_dict(), sort_keys=True),
                finding.first_seen.isoformat(),
                finding.last_seen.isoformat(),
                finding.duplicate_of,
                1 if finding.confirmed_by_operator else 0,
                finding.finding_id,
            ),
        )

    # --- Evidence ---

    @_require_open
    def add_evidence(self, meta: EvidenceMeta) -> EvidenceMeta:
        if not self.vault.verify(meta):
            raise RuntimeError("refusing to index evidence that fails integrity verification")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT INTO evidence(evidence_id, sha256, relative_path, payload_json, collected_at) "
                    "VALUES (?,?,?,?,?)",
                    (
                        meta.evidence_id,
                        meta.sha256,
                        meta.relative_path,
                        json.dumps(meta.to_dict(), sort_keys=True),
                        meta.collected_at.isoformat(),
                    ),
                )
                for fid in meta.finding_ids:
                    self._link_finding_evidence(fid, meta.evidence_id)
                    finding = self.get_finding(fid)
                    if finding and meta.evidence_id not in finding.evidence_ids:
                        finding.evidence_ids.append(meta.evidence_id)
                        finding.last_seen = utc_now()
                        self._update_finding_row(finding)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            self.audit("evidence_created", "evidence", meta.evidence_id, {
                "sha256": meta.sha256,
                "kind": meta.kind.value,
            })
        return meta

    @_require_open
    def get_evidence(self, evidence_id: str) -> Optional[EvidenceMeta]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM evidence WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
        if not row:
            return None
        return EvidenceMeta.from_dict(json.loads(row["payload_json"]))

    @_require_open
    def verify_evidence(self, evidence_id: str) -> bool:
        meta = self.get_evidence(evidence_id)
        if not meta:
            return False
        return self.vault.verify(meta)

    def _link_finding_evidence(self, finding_id: str, evidence_id: str) -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, linked_at) VALUES (?,?,?)",
            (finding_id, evidence_id, utc_now().isoformat()),
        )

    # --- Internal execution gateway (Phase 4E-2B; not in package __all__) ---

    _EXEC_ACTIVE = (
        "spawn_reserved",
        "spawn_claimed",
        "spawning",
        "running",
        "finalize_pending",
    )

    def _execution_txn(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        """Run fn(conn) under RLock + BEGIN IMMEDIATE. Fail closed if store closed."""
        self._ensure_open()
        assert self._conn is not None
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn(self._conn)
                self._conn.execute("COMMIT")
                return result
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _execution_get(self, execution_id: str) -> Optional[dict[str, Any]]:
        self._ensure_open()

        def work(conn: sqlite3.Connection):
            row = conn.execute(
                "SELECT * FROM execution_jobs WHERE execution_id=?", (execution_id,)
            ).fetchone()
            return dict(row) if row else None

        return self._execution_txn(work)

    def _execution_get_by_client_request(
        self, engagement_id: str, client_request_id: str
    ) -> Optional[dict[str, Any]]:
        self._ensure_open()

        def work(conn: sqlite3.Connection):
            row = conn.execute(
                "SELECT * FROM execution_jobs WHERE engagement_id=? AND client_request_id=?",
                (engagement_id, client_request_id),
            ).fetchone()
            return dict(row) if row else None

        return self._execution_txn(work)

    def _execution_reserve_or_busy(
        self,
        row: dict[str, Any],
        *,
        max_active_per_engagement: int = 1,
        requests_per_second: Optional[int] = None,
    ) -> tuple[str, Optional[dict[str, Any]]]:
        """
        Atomic: duplicate check + active slot + optional RPS bucket + insert.

        Returns:
          ("existing", row) | ("reserved", row) | ("busy", None) | ("rate_limited", None)

        Owner scope limits are enforced here. Intent cannot override them.
        """
        self._ensure_open()
        limit = int(max_active_per_engagement)
        if limit < 1 or limit > 32:
            raise ValueError("max_active_per_engagement must be in 1..32")
        rps = None if requests_per_second is None else int(requests_per_second)
        if rps is not None and rps < 1:
            raise ValueError("requests_per_second must be >= 1 when set")

        def work(conn: sqlite3.Connection):
            existing = conn.execute(
                "SELECT * FROM execution_jobs WHERE engagement_id=? AND client_request_id=?",
                (row["engagement_id"], row["client_request_id"]),
            ).fetchone()
            if existing:
                return ("existing", dict(existing))
            placeholders = ",".join("?" for _ in self._EXEC_ACTIVE)
            active = conn.execute(
                f"SELECT COUNT(*) AS c FROM execution_jobs WHERE engagement_id=? "
                f"AND state IN ({placeholders})",
                (row["engagement_id"], *self._EXEC_ACTIVE),
            ).fetchone()["c"]
            if int(active) >= limit:
                return ("busy", None)
            if rps is not None:
                import time as _time

                epoch = int(_time.time())
                # Drop old buckets (keep last 3 seconds).
                conn.execute(
                    "DELETE FROM execution_rate_buckets WHERE engagement_id=? AND bucket_epoch<?",
                    (row["engagement_id"], epoch - 3),
                )
                cur = conn.execute(
                    "SELECT reservation_count FROM execution_rate_buckets "
                    "WHERE engagement_id=? AND bucket_epoch=?",
                    (row["engagement_id"], epoch),
                ).fetchone()
                count = int(cur["reservation_count"]) if cur else 0
                if count >= rps:
                    return ("rate_limited", None)
                if cur:
                    conn.execute(
                        "UPDATE execution_rate_buckets SET reservation_count=reservation_count+1 "
                        "WHERE engagement_id=? AND bucket_epoch=?",
                        (row["engagement_id"], epoch),
                    )
                else:
                    conn.execute(
                        "INSERT INTO execution_rate_buckets(engagement_id, bucket_epoch, reservation_count) "
                        "VALUES (?,?,1)",
                        (row["engagement_id"], epoch),
                    )
            cols = list(row.keys())
            conn.execute(
                f"INSERT INTO execution_jobs({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})",
                tuple(row[c] for c in cols),
            )
            inserted = conn.execute(
                "SELECT * FROM execution_jobs WHERE execution_id=?",
                (row["execution_id"],),
            ).fetchone()
            return ("reserved", dict(inserted))

        return self._execution_txn(work)

    def _execution_transition(
        self,
        execution_id: str,
        from_states: set[str] | frozenset[str],
        to_state: str,
        **fields: Any,
    ) -> bool:
        """CAS state transition enforcing TRANSITIONS. Returns True if rowcount==1."""
        from .execution.states import IllegalTransitionError, assert_transition_allowed

        self._ensure_open()
        assert_transition_allowed(from_states, to_state)
        if "state" in fields:
            raise IllegalTransitionError("state must only be set via to_state")
        now = utc_now().isoformat()

        def work(conn: sqlite3.Connection):
            sets = ["state=?", "updated_at=?"]
            vals: list[Any] = [to_state, now]
            for k, v in fields.items():
                sets.append(f"{k}=?")
                vals.append(v)
            ph = ",".join("?" for _ in from_states)
            vals.extend([execution_id, *from_states])
            cur = conn.execute(
                f"UPDATE execution_jobs SET {', '.join(sets)} "
                f"WHERE execution_id=? AND state IN ({ph})",
                vals,
            )
            return cur.rowcount == 1

        return bool(self._execution_txn(work))

    def _execution_update(self, execution_id: str, **fields: Any) -> None:
        """Update non-state fields only. Use _execution_transition for state changes."""
        self._ensure_open()
        if not fields:
            return
        if "state" in fields or "overall_result" in fields:
            raise ValueError(
                "state/overall_result changes require _execution_transition (CAS)"
            )
        now = utc_now().isoformat()

        def work(conn: sqlite3.Connection):
            sets = ["updated_at=?"]
            vals: list[Any] = [now]
            for k, v in fields.items():
                sets.append(f"{k}=?")
                vals.append(v)
            vals.append(execution_id)
            conn.execute(
                f"UPDATE execution_jobs SET {', '.join(sets)} WHERE execution_id=?",
                vals,
            )

        self._execution_txn(work)

    def _execution_request_cancel(
        self, execution_id: str, *, requested_at: Optional[str] = None
    ) -> dict[str, Any]:
        """
        Record a cancellation request bound to an exact execution_id.

        Does not kill processes. Returns a status dict:
          not_found | already_terminal | already_requested | recorded
        """
        from .execution.states import TERMINAL_STATES

        self._ensure_open()
        when = requested_at or utc_now().isoformat()

        def work(conn: sqlite3.Connection):
            row = conn.execute(
                "SELECT * FROM execution_jobs WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
            if not row:
                return {"status": "not_found", "execution_id": execution_id}
            d = dict(row)
            if d["state"] in TERMINAL_STATES:
                return {
                    "status": "already_terminal",
                    "execution_id": execution_id,
                    "state": d["state"],
                    "overall_result": d["overall_result"],
                }
            if d.get("cancel_requested_at"):
                return {
                    "status": "already_requested",
                    "execution_id": execution_id,
                    "state": d["state"],
                    "cancel_requested_at": d["cancel_requested_at"],
                }
            conn.execute(
                "UPDATE execution_jobs SET cancel_requested_at=?, updated_at=? "
                "WHERE execution_id=? AND cancel_requested_at IS NULL "
                f"AND state NOT IN ({','.join('?' for _ in TERMINAL_STATES)})",
                (when, when, execution_id, *TERMINAL_STATES),
            )
            cur = conn.execute(
                "SELECT * FROM execution_jobs WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
            out = dict(cur) if cur else d
            if out.get("cancel_requested_at") == when:
                return {
                    "status": "recorded",
                    "execution_id": execution_id,
                    "state": out["state"],
                    "cancel_requested_at": when,
                }
            # Lost race to terminal or duplicate.
            if out["state"] in TERMINAL_STATES:
                return {
                    "status": "already_terminal",
                    "execution_id": execution_id,
                    "state": out["state"],
                    "overall_result": out["overall_result"],
                }
            return {
                "status": "already_requested",
                "execution_id": execution_id,
                "state": out["state"],
                "cancel_requested_at": out.get("cancel_requested_at"),
            }

        return self._execution_txn(work)

    def _execution_cleanup_spools(
        self,
        *,
        ttl_days: int,
        now: Optional[datetime] = None,
    ) -> list[dict[str, Any]]:
        """
        Delete spool directories for eligible finalized jobs older than ttl_days.

        Retains indeterminate and active jobs. Idempotent and audited.
        """
        from .execution.states import ACTIVE_STATES, TERMINAL_STATES
        from .execution.spool import spool_dir
        from .schema import new_id

        self._ensure_open()
        if int(ttl_days) < 1:
            raise ValueError("ttl_days must be >= 1")
        when = now or utc_now()
        cutoff = when.timestamp() - (int(ttl_days) * 86400)
        cleaned: list[dict[str, Any]] = []

        # Eligible terminal states that are resolved (not indeterminate).
        eligible = TERMINAL_STATES - {"indeterminate"}

        def work(conn: sqlite3.Connection):
            rows = conn.execute(
                "SELECT execution_id, state, overall_result, spool_path_rel, finalized_at "
                "FROM execution_jobs WHERE finalized_at IS NOT NULL"
            ).fetchall()
            out = []
            for row in rows:
                d = dict(row)
                if d["state"] in ACTIVE_STATES:
                    continue
                if d["state"] not in eligible:
                    continue
                if d["state"] == "indeterminate" or d["overall_result"] == "indeterminate":
                    continue
                try:
                    from datetime import datetime as _dt

                    fin = _dt.fromisoformat(d["finalized_at"])
                    if fin.tzinfo is None:
                        continue
                    if fin.timestamp() > cutoff:
                        continue
                except Exception:
                    continue
                out.append(d)
            return out

        victims = self._execution_txn(work)
        from .execution.spool import (
            SpoolPathError,
            expected_spool_path_rel,
            resolve_confined_spool_dir,
        )
        import shutil

        for d in victims:
            eid = d["execution_id"]
            rel_db = d.get("spool_path_rel")
            # Never delete if job somehow became active again.
            cur = self._execution_get(eid)
            if not cur or cur["state"] in ACTIVE_STATES:
                continue
            if cur["state"] == "indeterminate" or cur["overall_result"] == "indeterminate":
                continue

            try:
                expected_rel = expected_spool_path_rel(eid)
                path = resolve_confined_spool_dir(self.root, eid, rel_db)
            except SpoolPathError as exc:
                cid = new_id("sclean")
                reason = "spool_path_rejected"
                detail = str(exc)

                def reject_row(
                    conn: sqlite3.Connection,
                    _cid=cid,
                    _eid=eid,
                    _rel=str(rel_db or ""),
                    _reason=reason,
                ):
                    conn.execute(
                        "INSERT INTO spool_cleanup_audit"
                        "(cleanup_id, execution_id, spool_path_rel, reason, cleaned_at) "
                        "VALUES (?,?,?,?,?)",
                        (_cid, _eid, _rel, _reason, when.isoformat()),
                    )

                self._execution_txn(reject_row)
                self.audit(
                    "spool_cleanup_rejected",
                    "execution",
                    eid,
                    {
                        "reason": reason,
                        "detail": detail,
                        "spool_path_rel": rel_db,
                    },
                )
                continue

            # Idempotent: missing directory counts as already cleaned.
            if path.is_dir():
                marker = path / ".cleanup_in_progress"
                try:
                    marker.write_text(when.isoformat(), encoding="utf-8")
                    # Re-resolve after marker write to catch TOCTOU symlink swap.
                    path2 = resolve_confined_spool_dir(self.root, eid, expected_rel)
                    if path2 != path:
                        raise SpoolPathError("spool path changed during cleanup")
                    shutil.rmtree(path2)
                except SpoolPathError as exc:
                    self.audit(
                        "spool_cleanup_rejected",
                        "execution",
                        eid,
                        {"reason": "spool_path_rejected", "detail": str(exc)},
                    )
                    continue
                except OSError:
                    # Partial failure: safe to retry later (idempotent).
                    continue

            cid = new_id("sclean")

            def audit_row(
                conn: sqlite3.Connection,
                _cid=cid,
                _eid=eid,
                _rel=expected_rel,
            ):
                conn.execute(
                    "INSERT INTO spool_cleanup_audit"
                    "(cleanup_id, execution_id, spool_path_rel, reason, cleaned_at) "
                    "VALUES (?,?,?,?,?)",
                    (_cid, _eid, _rel, "ttl_expired", when.isoformat()),
                )

            self._execution_txn(audit_row)
            self.audit(
                "spool_cleaned",
                "execution",
                eid,
                {"reason": "ttl_expired", "spool_path_rel": expected_rel},
            )
            cleaned.append({"execution_id": eid, "spool_path_rel": expected_rel})
        return cleaned
