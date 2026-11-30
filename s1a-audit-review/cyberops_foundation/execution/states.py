"""Execution job state machine (Phase 4E-2B / S1-A)."""

from __future__ import annotations

ACTIVE_STATES = frozenset(
    {
        "spawn_reserved",
        "spawn_claimed",
        "spawning",
        "running",
        "finalize_pending",
    }
)

TERMINAL_STATES = frozenset(
    {
        "recorded_success",
        "completed_with_warnings",
        "failed",
        "refused",
        "indeterminate",
        "abandoned",
        "cancelled",
    }
)

# Legal transitions: from -> allowed next states
# Enforced by FoundationStore._execution_transition.
TRANSITIONS: dict[str, frozenset[str]] = {
    "spawn_reserved": frozenset(
        {"spawn_claimed", "refused", "abandoned", "cancelled"}
    ),
    "spawn_claimed": frozenset(
        {
            "spawning",
            "indeterminate",
            "failed",
            "refused",
            "finalize_pending",
            "cancelled",
        }
    ),
    "spawning": frozenset(
        {
            "running",
            "indeterminate",
            "failed",
            "refused",
            "finalize_pending",
            "cancelled",
        }
    ),
    "running": frozenset(
        {"finalize_pending", "indeterminate", "failed", "cancelled"}
    ),
    "finalize_pending": frozenset(
        {
            "recorded_success",
            "completed_with_warnings",
            "failed",
            "indeterminate",
            "cancelled",
        }
    ),
}


class IllegalTransitionError(ValueError):
    """Raised when a proposed state transition is not in TRANSITIONS."""


def assert_transition_allowed(
    from_states: set[str] | frozenset[str], to_state: str
) -> None:
    if not from_states:
        raise IllegalTransitionError("from_states must be non-empty")
    for fs in from_states:
        allowed = TRANSITIONS.get(fs)
        if not allowed or to_state not in allowed:
            raise IllegalTransitionError(
                f"illegal execution transition: {fs} -> {to_state}"
            )
