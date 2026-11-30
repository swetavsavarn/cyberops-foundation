"""Scope engine and related foundation errors (Phase 4E-1)."""


class ScopeError(Exception):
    """Base scope / policy error."""


class ScopeConfigError(ScopeError):
    """Invalid, malformed, or inconsistent scope configuration."""


class ScopeAmbiguityError(ScopeError):
    """Ambiguous input that must fail closed."""


class ConfirmationError(ScopeError):
    """Confirmation ceremony / event failure."""


class KeyLifecycleError(ScopeError):
    """HMAC key lifecycle failure (missing, revoked, corrupt)."""


class StoreOwnershipError(ScopeError):
    """Another live FoundationStore already owns this storage root."""


class StoreClosedError(ScopeError):
    """FoundationStore was closed (or constructor aborted); operation rejected."""
