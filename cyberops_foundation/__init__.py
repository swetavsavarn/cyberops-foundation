"""CyberOps foundation: findings, evidence, approvals, deterministic scope engine."""

from .schema import (
    SCHEMA_VERSION,
    Finding,
    FindingStatus,
    EvidenceKind,
    EvidenceMeta,
    AttackRelation,
    RelatedEntity,
)
from .vault import EvidenceVault
from .approvals import (
    ApprovalGrant,
    ApprovalRecord,
    ApprovalError,
    VerifiedApproval,
    compute_action_fingerprint,
    compute_scope_hash,
)
from .key_lifecycle import KeyCatalogResult, KeyMeta
from .confirmation import PURPOSE_APPROVAL, PURPOSE_FINDING
from .store import FoundationStore
from .scope_schema import (
    SCOPE_SCHEMA_VERSION,
    EvaluateRequest,
    TargetRef,
    PolicyDecision,
    PolicyDecisionType,
    ScopeConfig,
)
from .scope_loader import load_scope_dict, load_scope_file
from .scope_evaluator import evaluate
from .scope_exceptions import (
    ScopeError,
    ScopeConfigError,
    ConfirmationError,
    KeyLifecycleError,
    StoreOwnershipError,
    StoreClosedError,
)

__all__ = [
    "SCHEMA_VERSION",
    "SCOPE_SCHEMA_VERSION",
    "Finding",
    "FindingStatus",
    "EvidenceKind",
    "EvidenceMeta",
    "AttackRelation",
    "RelatedEntity",
    "EvidenceVault",
    "ApprovalRecord",
    "ApprovalError",
    "VerifiedApproval",
    "ApprovalGrant",
    "KeyMeta",
    "KeyCatalogResult",
    "PURPOSE_APPROVAL",
    "PURPOSE_FINDING",
    "compute_action_fingerprint",
    "compute_scope_hash",
    "FoundationStore",
    "EvaluateRequest",
    "TargetRef",
    "PolicyDecision",
    "PolicyDecisionType",
    "ScopeConfig",
    "load_scope_dict",
    "load_scope_file",
    "evaluate",
    "ScopeError",
    "ScopeConfigError",
    "ConfirmationError",
    "KeyLifecycleError",
    "StoreOwnershipError",
    "StoreClosedError",
]

__version__ = "0.2.0"
