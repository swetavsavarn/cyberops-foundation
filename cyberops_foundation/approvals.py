"""Signed approval records bound to confirmation events and key_id (Phase 4E-1)."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .schema import new_id, utc_now, _parse_dt
from .scope_exceptions import ConfirmationError, KeyLifecycleError

SIGNING_ALG = "HMAC-SHA256"


class ApprovalError(Exception):
    """Approval validation or policy failure."""


@dataclass(frozen=True)
class VerifiedApproval:
    """
    Deprecated audit helper — NOT accepted by the evaluator for ALLOW.

    Prefer FoundationStore.authorize_approval_for_request / evaluate_and_record.
    Caller-constructed VerifiedApproval cannot authorize.
    """

    approval_id: str
    action_fingerprint: str
    scope_hash: str
    key_id: str
    verified_at_iso: str


@dataclass(frozen=True)
class ApprovalGrant:
    """
    Audit receipt from FoundationStore.create_approval_grant after verification.

    Not an authorization token: public evaluate() never ALLOWs based on this object.
    Authorization is only via FoundationStore.evaluate_and_record / authorize_approval_for_request
    against the persisted ApprovalRecord (signature, key, expiry, revocation).
    """

    approval_id: str
    action_fingerprint: str
    scope_hash: str
    key_id: str
    evaluation_time_iso: str
    approval_expires_at_iso: Optional[str]
    mac: str = ""


def compute_action_fingerprint(action: dict[str, Any]) -> str:
    canonical = json.dumps(action, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_scope_hash(scope_config: dict[str, Any]) -> str:
    canonical = json.dumps(scope_config, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _signing_payload(record_body: dict[str, Any]) -> bytes:
    body = {k: v for k, v in record_body.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _sign_approval_body(body: dict[str, Any], key: bytes) -> str:
    """Internal signing helper. Not a public API for ordinary callers."""
    return hmac.new(key, _signing_payload(body), hashlib.sha256).hexdigest()


@dataclass
class ApprovalRecord:
    schema_version: str
    approval_id: str
    action_fingerprint: str
    scope_hash: str
    approved_at: datetime
    operator_identity: str
    expires_at: Optional[datetime]
    revoked: bool
    revoked_at: Optional[datetime]
    signing_alg: str
    signature: str
    key_id: str
    confirmation_event_id: str
    nonce_hash: str
    action_summary: str = ""
    source: str = "explicit_user_confirmation"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "approval_id": self.approval_id,
            "action_fingerprint": self.action_fingerprint,
            "scope_hash": self.scope_hash,
            "approved_at": self.approved_at.isoformat(),
            "operator_identity": self.operator_identity,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "revoked": self.revoked,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "signing_alg": self.signing_alg,
            "signature": self.signature,
            "key_id": self.key_id,
            "confirmation_event_id": self.confirmation_event_id,
            "nonce_hash": self.nonce_hash,
            "action_summary": self.action_summary,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApprovalRecord":
        return cls(
            schema_version=str(data["schema_version"]),
            approval_id=str(data["approval_id"]),
            action_fingerprint=str(data["action_fingerprint"]),
            scope_hash=str(data["scope_hash"]),
            approved_at=_parse_dt(data["approved_at"]),
            operator_identity=str(data["operator_identity"]),
            expires_at=_parse_dt(data["expires_at"]) if data.get("expires_at") else None,
            revoked=bool(data.get("revoked") or False),
            revoked_at=_parse_dt(data["revoked_at"]) if data.get("revoked_at") else None,
            signing_alg=str(data["signing_alg"]),
            signature=str(data["signature"]),
            key_id=str(data.get("key_id") or ""),
            confirmation_event_id=str(data.get("confirmation_event_id") or ""),
            nonce_hash=str(data.get("nonce_hash") or ""),
            action_summary=str(data.get("action_summary") or ""),
            source=str(data.get("source") or ""),
        )


class ApprovalStore:
    """
    Internal sign/verify helper. Constructed only by FoundationStore.
    Does not expose raw key bytes on the public attribute surface.
    """

    def __init__(self, *, key: bytes, key_id: str):
        if len(key) < 32:
            raise KeyLifecycleError("HMAC key too short")
        if not key_id:
            raise KeyLifecycleError("key_id required")
        self._key = key
        self.key_id = key_id

    def create_from_confirmation_event(
        self,
        *,
        event: Any,
        action: dict[str, Any],
        scope_hash: str,
        ttl_seconds: Optional[int] = 86400,
        action_summary: str = "",
        allow_test_event: bool = False,
    ) -> ApprovalRecord:
        if getattr(event, "is_test_ceremony", False) and not allow_test_event:
            raise ConfirmationError("refusing test confirmation event in production path")
        if event.status != "pending":
            raise ApprovalError(f"confirmation event not pending: {event.status}")
        purpose = getattr(event, "purpose", "approval_creation")
        if purpose != "approval_creation":
            raise ApprovalError("confirmation event purpose is not approval_creation")
        fp = compute_action_fingerprint(action)
        if event.action_fingerprint != fp:
            raise ApprovalError("confirmation event action fingerprint mismatch")
        subject = getattr(event, "subject_fingerprint", fp)
        if subject != fp:
            raise ApprovalError("confirmation event subject fingerprint mismatch")
        if event.scope_hash != scope_hash:
            raise ApprovalError("confirmation event scope hash mismatch")
        if event.key_id_at_issue != self.key_id:
            raise ApprovalError("confirmation event key_id mismatch with current signer")
        now = utc_now()
        if now > event.expires_at:
            raise ApprovalError("confirmation event expired")

        expires = now + timedelta(seconds=ttl_seconds) if ttl_seconds else None
        body = {
            "schema_version": "1.1.0",
            "approval_id": new_id("apr"),
            "action_fingerprint": event.action_fingerprint,
            "scope_hash": scope_hash,
            "approved_at": now.isoformat(),
            "operator_identity": event.operator_claim,
            "expires_at": expires.isoformat() if expires else None,
            "revoked": False,
            "revoked_at": None,
            "signing_alg": SIGNING_ALG,
            "key_id": self.key_id,
            "confirmation_event_id": event.event_id,
            "nonce_hash": event.nonce_hash,
            "action_summary": action_summary,
            "source": "explicit_user_confirmation",
        }
        body["signature"] = _sign_approval_body(body, self._key)
        return ApprovalRecord.from_dict(body)

    def verify(
        self,
        record: ApprovalRecord,
        *,
        action: Optional[dict[str, Any]] = None,
        scope_hash: Optional[str] = None,
        scope_config: Optional[dict[str, Any]] = None,
        now: Optional[datetime] = None,
        key: Optional[bytes] = None,
        key_revoked: bool = False,
    ) -> None:
        if record.source != "explicit_user_confirmation":
            raise ApprovalError("approval source is not explicit_user_confirmation")
        if record.signing_alg != SIGNING_ALG:
            raise ApprovalError("unsupported signing algorithm")
        if record.revoked:
            raise ApprovalError("approval has been revoked")
        if not record.key_id:
            raise ApprovalError("approval missing key_id")
        if key_revoked:
            raise ApprovalError("signing key has been revoked")
        use_key = key if key is not None else self._key
        expected_sig = _sign_approval_body(record.to_dict(), use_key)
        if not hmac.compare_digest(expected_sig, record.signature):
            raise ApprovalError("invalid approval signature")

        current = now or utc_now()
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        if record.expires_at and current > record.expires_at:
            raise ApprovalError("approval has expired")

        if action is not None:
            fp = compute_action_fingerprint(action)
            if fp != record.action_fingerprint:
                raise ApprovalError("action fingerprint mismatch")
        sh = scope_hash
        if sh is None and scope_config is not None:
            sh = compute_scope_hash(scope_config)
        if sh is not None and sh != record.scope_hash:
            raise ApprovalError("scope hash mismatch")

    def revoke(self, record: ApprovalRecord) -> ApprovalRecord:
        record.revoked = True
        record.revoked_at = utc_now()
        body = record.to_dict()
        record.signature = _sign_approval_body(body, self._key)
        return record
