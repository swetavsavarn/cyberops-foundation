"""
Human confirmation ceremony (Phase 4E-1).

Challenge-response confirms that the *specific store-generated challenge* was
entered. It is NOT proof of authenticated human identity. Operator identity
strings remain claims unless a separate authentication mechanism exists.

Same-process limitation: hostile code in the trusted process (or with key-file
access) is outside this API-hardening guarantee. Underscore names are not a
security boundary.

Trusted issuance: FoundationStore.issue_confirmation_event owns the nonce,
verifies the typed response, builds the event, seals, and persists.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional, TextIO

from .scope_exceptions import ConfirmationError

PURPOSE_APPROVAL = "approval_creation"
PURPOSE_FINDING = "finding_confirmation"
VALID_PURPOSES = frozenset({PURPOSE_APPROVAL, PURPOSE_FINDING})

_AI_OPERATORS = frozenset(
    {"ai", "assistant", "agent", "llm", "hexstrike", "system", "bot", "automation"}
)
_NONCE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def allow_test_ceremony() -> bool:
    return os.environ.get("CYBEROPS_ALLOW_TEST_CONFIRMATION") == "1"


def validate_human_operator_claim(operator_claim: str) -> str:
    if not operator_claim or not str(operator_claim).strip():
        raise ConfirmationError("operator_claim required")
    claim = str(operator_claim).strip()
    if claim.lower() in _AI_OPERATORS:
        raise ConfirmationError(
            "operator_claim must refer to a human operator, not an AI/system identity"
        )
    return claim


def validate_confirmation_fields(
    *,
    purpose: str,
    subject_fingerprint: str,
    operator_claim: str,
    action_fingerprint: str,
    scope_hash: str,
    key_id_at_issue: str,
    is_test_ceremony: bool = False,
) -> str:
    """Central validation for confirmation field bindings."""
    if purpose not in VALID_PURPOSES:
        raise ConfirmationError(f"invalid confirmation purpose: {purpose}")
    if not subject_fingerprint or not str(subject_fingerprint).strip():
        raise ConfirmationError("subject_fingerprint required")
    if not action_fingerprint or not scope_hash or not key_id_at_issue:
        raise ConfirmationError("action_fingerprint, scope_hash, key_id_at_issue required")
    if subject_fingerprint != action_fingerprint:
        raise ConfirmationError("subject_fingerprint must equal action_fingerprint")
    if is_test_ceremony and not allow_test_ceremony():
        raise ConfirmationError("test confirmation events require CYBEROPS_ALLOW_TEST_CONFIRMATION=1")
    return validate_human_operator_claim(operator_claim)


def _issuance_payload(event: "ConfirmationEvent") -> bytes:
    body = {
        "event_id": event.event_id,
        "nonce_hash": event.nonce_hash,
        "action_fingerprint": event.action_fingerprint,
        "scope_hash": event.scope_hash,
        "operator_claim": event.operator_claim,
        "created_at": event.created_at.isoformat(),
        "expires_at": event.expires_at.isoformat(),
        "key_id_at_issue": event.key_id_at_issue,
        "status": event.status,
        "purpose": event.purpose,
        "subject_fingerprint": event.subject_fingerprint,
        "is_test_ceremony": bool(event.is_test_ceremony),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def verify_confirmation_issuance(event: "ConfirmationEvent", key: bytes) -> None:
    """Fail closed unless issuance_mac matches sealed fields. Used by store only."""
    if not event.issuance_mac:
        raise ConfirmationError(
            "missing issuance mac — events must be issued via issue_confirmation_event"
        )
    if not _NONCE_HASH_RE.match(event.nonce_hash or ""):
        raise ConfirmationError("invalid nonce_hash")
    if len(key) < 32:
        raise ConfirmationError("issuance key too short")
    expected = hmac.new(key, _issuance_payload(event), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, event.issuance_mac):
        raise ConfirmationError("invalid confirmation issuance mac")


@dataclass
class ConfirmationEvent:
    event_id: str
    nonce_hash: str
    action_fingerprint: str
    scope_hash: str
    operator_claim: str
    created_at: datetime
    expires_at: datetime
    key_id_at_issue: str
    status: str  # pending | consumed | expired | revoked
    purpose: str
    subject_fingerprint: str
    consumed_at: Optional[datetime] = None
    approval_id: Optional[str] = None
    failure_reason: Optional[str] = None
    is_test_ceremony: bool = False
    issuance_mac: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "nonce_hash": self.nonce_hash,
            "action_fingerprint": self.action_fingerprint,
            "scope_hash": self.scope_hash,
            "operator_claim": self.operator_claim,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "key_id_at_issue": self.key_id_at_issue,
            "status": self.status,
            "purpose": self.purpose,
            "subject_fingerprint": self.subject_fingerprint,
            "consumed_at": self.consumed_at.isoformat() if self.consumed_at else None,
            "approval_id": self.approval_id,
            "failure_reason": self.failure_reason,
            "is_test_ceremony": self.is_test_ceremony,
            "issuance_mac": self.issuance_mac,
        }


class InteractiveConfirmationCeremony:
    """
    Production ceremony collector: prompts for the store-provided challenge string.

    Does not build ConfirmationEvent objects and does not prove human identity —
    only returns what was typed for the store to compare.
    """

    is_test_ceremony = False

    def __init__(self, input_stream: Optional[TextIO] = None, output_stream: Optional[TextIO] = None):
        self._in = input_stream
        self._out = output_stream

    def prompt_confirmation(
        self,
        *,
        challenge: str,
        purpose: str,
        subject_fingerprint: str,
        action_fingerprint: str,
        operator_claim: str,
    ) -> str:
        if self._out is not None:
            self._out.write(
                f"Confirm purpose={purpose} subject={subject_fingerprint[:16]}…\n"
                f"Type exactly: {challenge}\n"
            )
            self._out.flush()
        if self._in is None:
            raise ConfirmationError("no input stream for interactive confirmation")
        response = self._in.readline()
        if response is None:
            raise ConfirmationError("empty confirmation response")
        return response.strip()
