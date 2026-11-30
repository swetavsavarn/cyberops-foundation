"""Shared test helpers for confirmation ceremonies."""

from __future__ import annotations

import os
from typing import Any

from cyberops_foundation.approvals import compute_action_fingerprint
from cyberops_foundation.confirmation import PURPOSE_APPROVAL, PURPOSE_FINDING
from cyberops_foundation.store import FoundationStore


def mint_approval(
    store: FoundationStore,
    action: dict[str, Any],
    scope_hash: str,
    *,
    operator: str = "local-operator",
    ttl_seconds: int = 86400,
    nonce: str = "unused",  # store owns nonce; kept for call-site compat
):
    del nonce
    os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
    try:
        from cyberops_foundation.testing.confirmation_scripted import (
            ScriptedConfirmationCeremony,
        )

        fp = compute_action_fingerprint(action)
        cer = ScriptedConfirmationCeremony(echo_challenge=True)
        ev = store.issue_confirmation_event(
            cer,
            purpose=PURPOSE_APPROVAL,
            subject_fingerprint=fp,
            action_fingerprint=fp,
            scope_hash=scope_hash,
            operator_claim=operator,
        )
        return store.create_approval_from_event(
            ev.event_id,
            action=action,
            scope_hash=scope_hash,
            ttl_seconds=ttl_seconds,
            allow_test_event=True,
        )
    finally:
        os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)


def mint_finding_confirm_event(
    store: FoundationStore,
    finding_id: str,
    scope_hash: str,
    *,
    operator: str = "local-operator",
    nonce: str = "unused",
):
    """Leaves CYBEROPS_ALLOW_TEST_CONFIRMATION=1 set so confirm_finding can consume test events."""
    del nonce
    os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
    from cyberops_foundation.testing.confirmation_scripted import (
        ScriptedConfirmationCeremony,
    )

    subject = compute_action_fingerprint({"confirm_finding": finding_id})
    cer = ScriptedConfirmationCeremony(echo_challenge=True)
    return store.issue_confirmation_event(
        cer,
        purpose=PURPOSE_FINDING,
        subject_fingerprint=subject,
        action_fingerprint=subject,
        scope_hash=scope_hash,
        operator_claim=operator,
    )
