"""
Test-only confirmation ceremony collector.

Requires CYBEROPS_ALLOW_TEST_CONFIRMATION=1.
Implements prompt_confirmation only — the store owns the nonce/challenge.
"""

from __future__ import annotations

from typing import Optional

from cyberops_foundation.confirmation import allow_test_ceremony
from cyberops_foundation.scope_exceptions import ConfirmationError


class ScriptedConfirmationCeremony:
    """
    Test double for FoundationStore.issue_confirmation_event.

    - echo_challenge=True: return the store-provided challenge (correct response).
    - typed_response=...: return that string (use for wrong-response tests).
    """

    is_test_ceremony = True

    def __init__(
        self,
        *,
        echo_challenge: bool = False,
        typed_response: Optional[str] = None,
    ):
        if not allow_test_ceremony():
            raise ConfirmationError(
                "ScriptedConfirmationCeremony requires CYBEROPS_ALLOW_TEST_CONFIRMATION=1"
            )
        if not echo_challenge and typed_response is None:
            raise ConfirmationError("echo_challenge or typed_response required")
        self.echo_challenge = echo_challenge
        self.typed_response = typed_response

    def prompt_confirmation(
        self,
        *,
        challenge: str,
        purpose: str,
        subject_fingerprint: str,
        action_fingerprint: str,
        operator_claim: str,
    ) -> str:
        if not allow_test_ceremony():
            raise ConfirmationError(
                "ScriptedConfirmationCeremony requires CYBEROPS_ALLOW_TEST_CONFIRMATION=1"
            )
        if self.echo_challenge:
            return challenge
        assert self.typed_response is not None
        # Still require exact match semantics at store; return wrong string for negative tests
        return self.typed_response
