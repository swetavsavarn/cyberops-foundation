"""Versioned finding / evidence / relation schemas (Phase 4E-0)."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Optional

SCHEMA_VERSION = "1.0.0"

# Statuses are distinct. Scanner/AI output must never jump to CONFIRMED.
class FindingStatus(str, Enum):
    OBSERVED = "observed"  # raw tool signal ingested
    SUSPECTED = "suspected"  # hypothesis or weak signal
    VALIDATED = "validated"  # replay/differential evidence supports it
    CONFIRMED = "confirmed"  # explicit human confirmation of impact
    REJECTED = "rejected"  # closed as FP / out of scope
    DUPLICATE = "duplicate"  # merged into canonical finding


class EvidenceKind(str, Enum):
    RAW_TOOL_OUTPUT = "raw_tool_output"
    HTTP_EXCHANGE = "http_exchange"
    METADATA = "metadata"
    SCREENSHOT = "screenshot"
    BINARY_ARTIFACT = "binary_artifact"
    OTHER = "other"


_ALLOWED_STATUS_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.OBSERVED: {
        FindingStatus.SUSPECTED,
        FindingStatus.VALIDATED,
        FindingStatus.REJECTED,
        FindingStatus.DUPLICATE,
    },
    FindingStatus.SUSPECTED: {
        FindingStatus.OBSERVED,
        FindingStatus.VALIDATED,
        FindingStatus.REJECTED,
        FindingStatus.DUPLICATE,
    },
    FindingStatus.VALIDATED: {
        FindingStatus.CONFIRMED,  # only via explicit confirm API
        FindingStatus.REJECTED,
        FindingStatus.DUPLICATE,
    },
    FindingStatus.CONFIRMED: {FindingStatus.REJECTED},
    FindingStatus.REJECTED: {
        FindingStatus.OBSERVED,  # explicit reopen only via store.reopen_finding
    },
    FindingStatus.DUPLICATE: set(),
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _canon_str(value: Optional[str]) -> str:
    if not value:
        return ""
    return re.sub(r"\s+", " ", value.strip().lower())


@dataclass
class RelatedEntity:
    entity_type: str  # host | url | endpoint | parameter | identity | service | other
    value: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "value": self.value,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RelatedEntity":
        return cls(
            entity_type=str(data["entity_type"]),
            value=str(data["value"]),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class AttackRelation:
    """Potential attack-path edge; does not imply confirmed exploitability."""

    relation_id: str
    relation_type: str  # enables | prerequisite | related | same_root_cause
    from_finding_id: str
    to_finding_id: str
    confidence: float = 0.0
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AttackRelation":
        return cls(**{f.name: data[f.name] for f in fields(cls) if f.name in data})


@dataclass
class EvidenceMeta:
    evidence_id: str
    kind: EvidenceKind
    source_tool: str
    collected_at: datetime
    sha256: str
    relative_path: str  # under vault root
    media_type: str = "application/octet-stream"
    run_id: str = ""
    finding_ids: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # Never store secrets/credentials in metadata.

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind.value,
            "source_tool": self.source_tool,
            "collected_at": self.collected_at.isoformat(),
            "sha256": self.sha256,
            "relative_path": self.relative_path,
            "media_type": self.media_type,
            "run_id": self.run_id,
            "finding_ids": list(self.finding_ids),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceMeta":
        return cls(
            evidence_id=str(data["evidence_id"]),
            kind=EvidenceKind(data["kind"]),
            source_tool=str(data["source_tool"]),
            collected_at=_parse_dt(data["collected_at"]),
            sha256=str(data["sha256"]),
            relative_path=str(data["relative_path"]),
            media_type=str(data.get("media_type") or "application/octet-stream"),
            run_id=str(data.get("run_id") or ""),
            finding_ids=list(data.get("finding_ids") or []),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class Finding:
    schema_version: str
    finding_id: str
    canonical_key: str
    status: FindingStatus
    category: str
    subtype: str
    title: str
    description: str
    impact: str
    remediation: str
    asset: str
    url: str
    endpoint: str
    parameter: str
    location: str  # query | body | header | path | cookie | code | host | other
    source_tool: str
    source_run_id: str
    confidence: float
    first_seen: datetime
    last_seen: datetime
    evidence_ids: list[str] = field(default_factory=list)
    related_entities: list[RelatedEntity] = field(default_factory=list)
    attack_relations: list[AttackRelation] = field(default_factory=list)
    duplicate_of: Optional[str] = None
    confirmed_by_operator: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "finding_id": self.finding_id,
            "canonical_key": self.canonical_key,
            "status": self.status.value,
            "category": self.category,
            "subtype": self.subtype,
            "title": self.title,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "asset": self.asset,
            "url": self.url,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "location": self.location,
            "source_tool": self.source_tool,
            "source_run_id": self.source_run_id,
            "confidence": self.confidence,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "evidence_ids": list(self.evidence_ids),
            "related_entities": [e.to_dict() for e in self.related_entities],
            "attack_relations": [r.to_dict() for r in self.attack_relations],
            "duplicate_of": self.duplicate_of,
            "confirmed_by_operator": self.confirmed_by_operator,
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
            finding_id=str(data["finding_id"]),
            canonical_key=str(data["canonical_key"]),
            status=FindingStatus(data["status"]),
            category=str(data["category"]),
            subtype=str(data.get("subtype") or ""),
            title=str(data["title"]),
            description=str(data.get("description") or ""),
            impact=str(data.get("impact") or ""),
            remediation=str(data.get("remediation") or ""),
            asset=str(data.get("asset") or ""),
            url=str(data.get("url") or ""),
            endpoint=str(data.get("endpoint") or ""),
            parameter=str(data.get("parameter") or ""),
            location=str(data.get("location") or ""),
            source_tool=str(data.get("source_tool") or ""),
            source_run_id=str(data.get("source_run_id") or ""),
            confidence=float(data.get("confidence") or 0.0),
            first_seen=_parse_dt(data["first_seen"]),
            last_seen=_parse_dt(data["last_seen"]),
            evidence_ids=list(data.get("evidence_ids") or []),
            related_entities=[
                RelatedEntity.from_dict(e) for e in (data.get("related_entities") or [])
            ],
            attack_relations=[
                AttackRelation.from_dict(r) for r in (data.get("attack_relations") or [])
            ],
            duplicate_of=data.get("duplicate_of"),
            confirmed_by_operator=bool(data.get("confirmed_by_operator") or False),
            extra=dict(data.get("extra") or {}),
        )

    def validate(self) -> None:
        if not self.finding_id:
            raise ValueError("finding_id required")
        if not self.canonical_key:
            raise ValueError("canonical_key required")
        if not self.title:
            raise ValueError("title required")
        if not self.category:
            raise ValueError("category required")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError("confidence must be in [0, 1]")
        if self.status == FindingStatus.CONFIRMED and not self.confirmed_by_operator:
            raise ValueError(
                "confirmed findings require confirmed_by_operator=True "
                "(explicit operator confirmation)"
            )
        if self.status == FindingStatus.DUPLICATE and not self.duplicate_of:
            raise ValueError("duplicate findings require duplicate_of")
        # Forbid secret-looking keys in extra
        _assert_no_secrets(self.extra)


def compute_canonical_key(
    *,
    category: str,
    subtype: str,
    asset: str,
    url: str,
    endpoint: str,
    parameter: str,
    location: str,
) -> str:
    """Stable dedup identity independent of tool run."""
    parts = [
        _canon_str(category),
        _canon_str(subtype),
        _canon_str(asset),
        _canon_str(url),
        _canon_str(endpoint),
        _canon_str(parameter),
        _canon_str(location),
    ]
    blob = "|".join(parts).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def create_finding(
    *,
    category: str,
    title: str,
    status: FindingStatus = FindingStatus.OBSERVED,
    subtype: str = "",
    description: str = "",
    impact: str = "",
    remediation: str = "",
    asset: str = "",
    url: str = "",
    endpoint: str = "",
    parameter: str = "",
    location: str = "",
    source_tool: str = "",
    source_run_id: str = "",
    confidence: float = 0.5,
    evidence_ids: Optional[Iterable[str]] = None,
    related_entities: Optional[Iterable[RelatedEntity]] = None,
    confirmed_by_operator: bool = False,
    extra: Optional[dict[str, Any]] = None,
) -> Finding:
    if status == FindingStatus.CONFIRMED and not confirmed_by_operator:
        raise ValueError(
            "Cannot create CONFIRMED finding without explicit operator confirmation"
        )
    now = utc_now()
    finding = Finding(
        schema_version=SCHEMA_VERSION,
        finding_id=new_id("find"),
        canonical_key=compute_canonical_key(
            category=category,
            subtype=subtype,
            asset=asset,
            url=url,
            endpoint=endpoint,
            parameter=parameter,
            location=location,
        ),
        status=status,
        category=category,
        subtype=subtype,
        title=title,
        description=description,
        impact=impact,
        remediation=remediation,
        asset=asset,
        url=url,
        endpoint=endpoint,
        parameter=parameter,
        location=location,
        source_tool=source_tool,
        source_run_id=source_run_id,
        confidence=confidence,
        first_seen=now,
        last_seen=now,
        evidence_ids=list(evidence_ids or []),
        related_entities=list(related_entities or []),
        attack_relations=[],
        duplicate_of=None,
        confirmed_by_operator=confirmed_by_operator,
        extra=dict(extra or {}),
    )
    finding.validate()
    return finding


def transition_status(
    finding: Finding,
    new_status: FindingStatus,
    *,
    confirmed_by_operator: bool = False,
) -> Finding:
    allowed = _ALLOWED_STATUS_TRANSITIONS.get(finding.status, set())
    if new_status not in allowed:
        raise ValueError(
            f"Illegal status transition {finding.status.value} -> {new_status.value}"
        )
    if new_status == FindingStatus.CONFIRMED:
        if not confirmed_by_operator:
            raise ValueError(
                "Transition to confirmed requires confirmed_by_operator=True"
            )
        finding.confirmed_by_operator = True
    finding.status = new_status
    finding.last_seen = utc_now()
    finding.validate()
    return finding


def _parse_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    text = str(value)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)",
    re.I,
)


def _assert_no_secrets(data: dict[str, Any], path: str = "extra") -> None:
    for key, value in data.items():
        if _SECRET_KEY_RE.search(str(key)):
            raise ValueError(f"Forbidden secret-like key at {path}.{key}")
        if isinstance(value, dict):
            _assert_no_secrets(value, f"{path}.{key}")
