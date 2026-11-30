"""Results & Evidence Engine — vault preserve + normalize + finding upsert."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union

from ..schema import (
    EvidenceKind,
    EvidenceMeta,
    Finding,
    FindingStatus,
    RelatedEntity,
    _SECRET_KEY_RE,
    create_finding,
)
from ..store import FoundationStore
from .models import HostRecord, NormalizedScanResult, PortRecord, ScriptResultRecord
from .nmap_xml_parser import parse_nmap_xml_file


@dataclass
class IngestionResult:
    scan_result: NormalizedScanResult
    evidence_meta: EvidenceMeta
    findings: list[Finding] = field(default_factory=list)
    deduplicated_count: int = 0
    skipped_closed_count: int = 0


def _sanitize_script_elements(obj: Any, *, _counter: Optional[list[int]] = None) -> Any:
    """
    Recursively sanitize NSE <elem>/<table> trees before storing in Finding.extra.

    Secret-like keys (schema._SECRET_KEY_RE) are renamed to redacted_attr_<n>
    and values replaced with "[REDACTED]" so Finding.validate() does not reject
    and raw secret material is not persisted in findings.
    """
    if _counter is None:
        _counter = [0]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            key_s = str(key)
            if _SECRET_KEY_RE.search(key_s):
                safe_key = f"redacted_attr_{_counter[0]}"
                _counter[0] += 1
                out[safe_key] = "[REDACTED]"
            else:
                out[key_s] = _sanitize_script_elements(value, _counter=_counter)
        return out
    if isinstance(obj, list):
        return [_sanitize_script_elements(item, _counter=_counter) for item in obj]
    return obj


def _host_asset(host: HostRecord) -> str:
    if host.primary_address:
        return host.primary_address
    if host.hostnames:
        return host.hostnames[0]
    return "unknown-host"


def _service_confidence(port: PortRecord) -> float:
    if port.service is None:
        return 0.5
    return max(0.0, min(1.0, float(port.service.conf) / 10.0))


def _script_looks_vulnerable(script: ScriptResultRecord) -> bool:
    blob = f"{script.output} {script.elements}".upper()
    return "VULNERABLE" in blob and "NOT VULNERABLE" not in blob


def _interesting_script(script: ScriptResultRecord) -> bool:
    sid = (script.script_id or "").lower()
    if not sid:
        return False
    if sid.startswith(("vuln", "ssl-", "http-", "smb-")):
        return True
    if sid in {"vuln", "exploit", "auth", "brute"}:
        return True
    return _script_looks_vulnerable(script)


def _port_entities(host: HostRecord, port: PortRecord) -> list[RelatedEntity]:
    ents: list[RelatedEntity] = [
        RelatedEntity(entity_type="host", value=_host_asset(host)),
    ]
    if port.service and port.service.name:
        ents.append(
            RelatedEntity(
                entity_type="service",
                value=port.service.name,
                metadata={
                    "product": port.service.product,
                    "version": port.service.version,
                    "protocol": port.protocol,
                    "port": port.port_id,
                },
            )
        )
        for cpe in port.service.cpes:
            ents.append(RelatedEntity(entity_type="other", value=cpe, metadata={"kind": "cpe"}))
    return ents


def _findings_for_host(
    host: HostRecord,
    *,
    evidence_id: str,
    execution_id: str,
    engagement_id: str,
) -> list[Finding]:
    asset = _host_asset(host)
    out: list[Finding] = []
    base_extra = {
        "source_kind": "tool_observed_fact",
        "engagement_id": engagement_id,
        "host_status": host.status,
        "hostnames": list(host.hostnames),
        "os_matches": [
            o.to_dict()
            for o in host.os_matches
            if o.accuracy >= 80
        ],
    }

    for port in host.ports:
        if port.state != "open":
            continue
        loc = f"{port.protocol}/{port.port_id}"
        svc = port.service
        title = f"Open {loc}"
        if svc and svc.name:
            title = f"Open {loc} ({svc.name})"
            if svc.product:
                title += f" {svc.product}"
                if svc.version:
                    title += f" {svc.version}"
        desc_parts = [
            f"Nmap observed {loc} in state '{port.state}'",
            f"reason={port.reason or 'n/a'}",
        ]
        if svc:
            desc_parts.append(
                f"service={svc.name} product={svc.product} version={svc.version} "
                f"conf={svc.conf}"
            )
            if svc.cpes:
                desc_parts.append("cpes=" + ",".join(svc.cpes))
        out.append(
            create_finding(
                category="network_service",
                subtype="open_port",
                title=title.strip(),
                status=FindingStatus.OBSERVED,
                description="; ".join(desc_parts),
                asset=asset,
                location=loc,
                source_tool="nmap",
                source_run_id=execution_id,
                confidence=_service_confidence(port),
                evidence_ids=[evidence_id],
                related_entities=_port_entities(host, port),
                extra={
                    **base_extra,
                    "protocol": port.protocol,
                    "port_id": port.port_id,
                    "state": port.state,
                    "reason": port.reason,
                    "service": svc.to_dict() if svc else None,
                },
            )
        )

        for script in port.scripts:
            if not _interesting_script(script):
                continue
            out.append(_script_finding(script, asset=asset, location=loc, evidence_id=evidence_id, execution_id=execution_id, engagement_id=engagement_id, base_extra=base_extra))

    for script in host.host_scripts:
        if not _interesting_script(script):
            continue
        out.append(
            _script_finding(
                script,
                asset=asset,
                location="host",
                evidence_id=evidence_id,
                execution_id=execution_id,
                engagement_id=engagement_id,
                base_extra=base_extra,
            )
        )
    return out


def _script_finding(
    script: ScriptResultRecord,
    *,
    asset: str,
    location: str,
    evidence_id: str,
    execution_id: str,
    engagement_id: str,
    base_extra: dict,
) -> Finding:
    vulnerable = _script_looks_vulnerable(script)
    status = FindingStatus.SUSPECTED if vulnerable else FindingStatus.OBSERVED
    extra = {
        **base_extra,
        "script_id": script.script_id,
        "script_scope": script.scope,
        "script_elements": _sanitize_script_elements(script.elements),
        "engagement_id": engagement_id,
    }
    if vulnerable:
        extra["severity"] = "high"
        extra["vuln_indicator"] = "VULNERABLE"
    return create_finding(
        category="nse_script",
        subtype=script.script_id,
        title=f"NSE {script.script_id} on {asset} ({location})",
        status=status,
        description=(script.output or "")[:4000],
        asset=asset,
        location=location,
        source_tool="nmap",
        source_run_id=execution_id,
        confidence=0.7 if vulnerable else 0.55,
        evidence_ids=[evidence_id],
        related_entities=[RelatedEntity(entity_type="host", value=asset)],
        extra=extra,
    )


class ResultsEngine:
    """Preserve raw evidence, normalize Nmap XML, upsert tool-observed findings."""

    def ingest_nmap_xml(
        self,
        store: FoundationStore,
        *,
        execution_id: str,
        xml_path: Union[Path, str],
        engagement_id: str = "",
    ) -> IngestionResult:
        path = Path(xml_path)
        if not execution_id:
            raise ValueError("execution_id is required")

        meta = store.vault.store_file_reference(
            path,
            kind=EvidenceKind.RAW_TOOL_OUTPUT,
            source_tool="nmap",
            media_type="application/xml",
            run_id=execution_id,
            metadata={
                "engagement_id": engagement_id,
                "source_kind": "tool_observed_fact",
            },
        )
        store.add_evidence(meta)

        scan = parse_nmap_xml_file(path, execution_id=execution_id)
        scan.raw_evidence_id = meta.evidence_id

        findings: list[Finding] = []
        deduplicated = 0
        skipped_closed = 0
        for host in scan.hosts:
            for finding in _findings_for_host(
                host,
                evidence_id=meta.evidence_id,
                execution_id=execution_id,
                engagement_id=engagement_id,
            ):
                # Hard guard: never ingest confirmed/validated
                if finding.status not in (
                    FindingStatus.OBSERVED,
                    FindingStatus.SUSPECTED,
                ):
                    raise RuntimeError(
                        f"refusing non-observed ingest status={finding.status.value}"
                    )
                original_id = finding.finding_id
                try:
                    upserted = store.upsert_finding(finding)
                except ValueError as exc:
                    if "refusing merge into closed finding" in str(exc):
                        skipped_closed += 1
                        scan.warnings.append(
                            "skipped closed finding merge "
                            f"canonical_key={finding.canonical_key} "
                            f"asset={finding.asset} location={finding.location}: {exc}"
                        )
                        continue
                    raise
                if (
                    finding.status == FindingStatus.DUPLICATE
                    or upserted.finding_id != original_id
                ):
                    deduplicated += 1
                findings.append(upserted)

        store.audit(
            "scan_results_ingested",
            "execution",
            execution_id,
            {
                "raw_evidence_id": meta.evidence_id,
                "sha256": meta.sha256,
                "hosts_count": len(scan.hosts),
                "findings_count": len(findings),
                "deduplicated_count": deduplicated,
                "skipped_closed_count": skipped_closed,
                "incomplete_scan": scan.incomplete_scan,
                "engagement_id": engagement_id,
            },
        )
        return IngestionResult(
            scan_result=scan,
            evidence_meta=meta,
            findings=findings,
            deduplicated_count=deduplicated,
            skipped_closed_count=skipped_closed,
        )
