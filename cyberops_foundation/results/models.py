"""Typed normalized scan result schemas (S1-C)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

RESULTS_SCHEMA_VERSION = "1.0.0"


@dataclass
class ServiceRecord:
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    method: str = ""
    conf: int = 0
    cpes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScriptResultRecord:
    script_id: str
    output: str = ""
    elements: dict[str, Any] = field(default_factory=dict)
    scope: str = "port"  # host | port

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PortRecord:
    protocol: str
    port_id: int
    state: str = ""
    reason: str = ""
    reason_ttl: Optional[int] = None
    service: Optional[ServiceRecord] = None
    scripts: list[ScriptResultRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "port_id": self.port_id,
            "state": self.state,
            "reason": self.reason,
            "reason_ttl": self.reason_ttl,
            "service": self.service.to_dict() if self.service else None,
            "scripts": [s.to_dict() for s in self.scripts],
        }


@dataclass
class OSMatchRecord:
    name: str
    accuracy: int = 0
    os_classes: list[dict[str, Any]] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HostRecord:
    addresses: list[dict[str, str]] = field(default_factory=list)
    primary_address: str = ""
    hostnames: list[str] = field(default_factory=list)
    status: str = ""
    status_reason: str = ""
    ports: list[PortRecord] = field(default_factory=list)
    os_matches: list[OSMatchRecord] = field(default_factory=list)
    host_scripts: list[ScriptResultRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "addresses": list(self.addresses),
            "primary_address": self.primary_address,
            "hostnames": list(self.hostnames),
            "status": self.status,
            "status_reason": self.status_reason,
            "ports": [p.to_dict() for p in self.ports],
            "os_matches": [o.to_dict() for o in self.os_matches],
            "host_scripts": [s.to_dict() for s in self.host_scripts],
        }


@dataclass
class ScanMetadata:
    scanner: str = ""
    args: str = ""
    start_time: str = ""
    end_time: str = ""
    version: str = ""
    xml_output_version: str = ""
    exit_status: str = ""
    summary_text: str = ""
    hosts_up: int = 0
    hosts_down: int = 0
    hosts_total: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NormalizedScanResult:
    schema_version: str
    execution_id: str
    metadata: ScanMetadata
    hosts: list[HostRecord] = field(default_factory=list)
    incomplete_scan: bool = False
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    raw_evidence_id: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "execution_id": self.execution_id,
            "metadata": self.metadata.to_dict(),
            "hosts": [h.to_dict() for h in self.hosts],
            "incomplete_scan": self.incomplete_scan,
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "raw_evidence_id": self.raw_evidence_id,
        }
