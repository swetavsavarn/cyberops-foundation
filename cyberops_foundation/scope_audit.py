"""Scope decision / config lifecycle audit helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .store import FoundationStore
    from .scope_schema import PolicyDecision, ScopeConfig


def record_decision(store: "FoundationStore", decision: "PolicyDecision") -> None:
    store.audit(
        "scope_decision",
        "scope_decision",
        decision.decision_id or "unknown",
        decision.deterministic_dict(),
    )


def record_config_event(
    store: "FoundationStore",
    event_type: str,
    config_id: str,
    details: dict[str, Any] | None = None,
) -> None:
    store.audit(event_type, "scope_config", config_id, details or {})
