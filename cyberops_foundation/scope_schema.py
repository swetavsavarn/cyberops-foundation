"""Scope configuration and evaluation request/decision schemas (Phase 4E-1)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional

SCOPE_SCHEMA_VERSION = "1.0.0"

HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "*"}
)
HTTP_SCHEMES = frozenset({"http", "https"})
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


class PolicyDecisionType(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_EXPLICIT_APPROVAL = "REQUIRE_EXPLICIT_APPROVAL"


class MethodPermission(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class WildcardMode(str, Enum):
    EXACT = "exact"
    CHILDREN_ONLY = "children_only"


@dataclass
class PathPattern:
    canonical_base: str
    wildcard_mode: WildcardMode
    raw: str = ""


@dataclass
class DomainRule:
    rule_id: str
    pattern: str  # exact or *.suffix
    is_wildcard: bool


@dataclass
class CidrRule:
    rule_id: str
    network: str  # canonical str of ip_network


@dataclass
class UrlIncludeRule:
    rule_id: str
    scheme: str
    host: str
    effective_port: int
    path: PathPattern
    protocols: list[str]
    ports: list[int]


@dataclass
class EndpointRule:
    rule_id: str
    http_method: str  # uppercase or *
    path: PathPattern
    hostname: Optional[str] = None
    ip: Optional[str] = None
    url_origin: Optional[dict[str, Any]] = None  # scheme, host, effective_port
    protocols: Optional[list[str]] = None  # None = unrestricted
    ports: Optional[list[int]] = None


@dataclass
class ExclusionSet:
    domains: list[DomainRule] = field(default_factory=list)
    ipv4: list[CidrRule] = field(default_factory=list)
    ipv6: list[CidrRule] = field(default_factory=list)
    paths: list[PathPattern] = field(default_factory=list)


@dataclass
class TimeWindow:
    start: str  # HH:MM
    end: str
    timezone: str
    days: list[str]


@dataclass
class RateLimits:
    requests_per_second: Optional[int] = None
    max_concurrency: Optional[int] = None


@dataclass
class ApprovalRequirements:
    default_ttl_seconds: int = 3600
    required_for: list[str] = field(default_factory=list)


@dataclass
class ScopeConfig:
    schema_version: str
    engagement_id: str
    config_version: int
    name: str
    domains: list[DomainRule]
    ipv4: list[CidrRule]
    ipv6: list[CidrRule]
    urls: list[UrlIncludeRule]
    endpoints: list[EndpointRule]
    exclusions: ExclusionSet
    methods: dict[str, MethodPermission]
    rate_limits: RateLimits
    time_windows: list[TimeWindow]  # empty list = unrestricted; must be present in raw
    approval_requirements: ApprovalRequirements
    config_hash: str = ""
    raw_canonical: dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> dict[str, Any]:
        return dict(self.raw_canonical)


@dataclass
class TargetRef:
    hostname: Optional[str] = None
    ip: Optional[str] = None
    url: Optional[str] = None
    protocol: Optional[str] = None
    port: Optional[int] = None
    transport: str = "http"  # http | non_http


@dataclass
class EvaluateRequest:
    target: TargetRef
    policy_method: str
    http_method: Optional[str]
    action: dict[str, Any]
    evaluation_time: datetime
    # Ignored by public evaluate(); evaluate_and_record may read approval_id from a grant
    approval_grant: Any = None
    # Used only by FoundationStore.evaluate_and_record for trusted authorization
    approval_id: Optional[str] = None
    redirect_hop: int = 0
    # Legacy fields — never sufficient for ALLOW
    verified_approval: Any = None
    approval: Any = None


@dataclass
class PolicyDecision:
    decision: PolicyDecisionType
    reason_code: str
    engagement_id: str
    config_version: int
    config_hash: str
    policy_method: str
    http_method: Optional[str]
    evaluation_time: datetime
    normalized_target: dict[str, Any] = field(default_factory=dict)
    matched_rule_id: Optional[str] = None
    specificity: Optional[tuple] = None
    approval_id: Optional[str] = None
    constraints: Optional[dict[str, Any]] = None
    path_applicable_endpoint_ids: list[str] = field(default_factory=list)
    broader_inclusion_suppressed: bool = False
    # audit-only filled by store
    decision_id: Optional[str] = None
    recorded_at: Optional[datetime] = None

    def deterministic_dict(self) -> dict[str, Any]:
        """Fields that must match on replay (excludes decision_id / recorded_at)."""
        return {
            "decision": self.decision.value,
            "reason_code": self.reason_code,
            "engagement_id": self.engagement_id,
            "config_version": self.config_version,
            "config_hash": self.config_hash,
            "policy_method": self.policy_method,
            "http_method": self.http_method,
            "evaluation_time": self.evaluation_time.isoformat(),
            "normalized_target": self.normalized_target,
            "matched_rule_id": self.matched_rule_id,
            "specificity": list(self.specificity) if self.specificity else None,
            "approval_id": self.approval_id,
            "constraints": self.constraints,
            "path_applicable_endpoint_ids": list(self.path_applicable_endpoint_ids),
            "broader_inclusion_suppressed": self.broader_inclusion_suppressed,
        }


def compute_config_hash(canonical_obj: dict[str, Any]) -> str:
    blob = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
