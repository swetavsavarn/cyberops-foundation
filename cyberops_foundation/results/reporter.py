"""Structured JSON and Markdown reports for normalized scan results."""

from __future__ import annotations

import json
from typing import Any, Optional

from ..schema import EvidenceMeta, Finding, FindingStatus
from .models import NormalizedScanResult


def render_json_report(
    result: NormalizedScanResult,
    findings: list[Finding],
    *,
    evidence_meta: Optional[EvidenceMeta] = None,
) -> str:
    payload: dict[str, Any] = {
        "report_type": "nmap_scan_results",
        "fact_boundary": (
            "Findings are tool-observed facts (observed|suspected). "
            "They are never operator-confirmed."
        ),
        "scan": result.to_dict(),
        "evidence": None,
        "findings": [f.to_dict() for f in findings],
        "finding_status_counts": _status_counts(findings),
    }
    if evidence_meta is not None:
        payload["evidence"] = {
            "evidence_id": evidence_meta.evidence_id,
            "sha256": evidence_meta.sha256,
            "kind": evidence_meta.kind.value,
            "source_tool": evidence_meta.source_tool,
            "media_type": evidence_meta.media_type,
            "run_id": evidence_meta.run_id,
            "relative_path": evidence_meta.relative_path,
        }
    return json.dumps(payload, indent=2, sort_keys=True)


def render_markdown_report(
    result: NormalizedScanResult,
    findings: list[Finding],
    *,
    evidence_meta: Optional[EvidenceMeta] = None,
) -> str:
    lines: list[str] = []
    lines.append("# Nmap Scan Results Report")
    lines.append("")
    lines.append(
        "> **Fact boundary:** All findings below are **tool-observed** "
        "(`observed` / `suspected`). None are operator-`confirmed`."
    )
    lines.append("")

    if result.incomplete_scan:
        lines.append("## ⚠️ Incomplete scan")
        lines.append("")
        lines.append(
            "This scan is marked **incomplete** (truncated XML, cancelled run, "
            "or missing `<runstats><finished>`). Results may be partial."
        )
        for w in result.warnings:
            lines.append(f"- {w}")
        lines.append("")

    meta = result.metadata
    lines.append("## Scan metadata")
    lines.append("")
    lines.append(f"- **Execution ID:** `{result.execution_id}`")
    lines.append(f"- **Scanner:** {meta.scanner or 'n/a'} {meta.version or ''}".rstrip())
    lines.append(f"- **Args:** `{meta.args or 'n/a'}`")
    lines.append(f"- **Start:** {meta.start_time or 'n/a'}")
    lines.append(f"- **End:** {meta.end_time or 'n/a'}")
    lines.append(f"- **Exit:** {meta.exit_status or 'n/a'}")
    lines.append(
        f"- **Hosts:** up={meta.hosts_up} down={meta.hosts_down} total={meta.hosts_total}"
    )
    lines.append(f"- **Incomplete:** `{result.incomplete_scan}`")
    lines.append("")

    lines.append("## Raw evidence")
    lines.append("")
    if evidence_meta is not None:
        lines.append(f"- **Evidence ID:** `{evidence_meta.evidence_id}`")
        lines.append(f"- **SHA-256:** `{evidence_meta.sha256}`")
        lines.append(f"- **Path:** `{evidence_meta.relative_path}`")
    elif result.raw_evidence_id:
        lines.append(f"- **Evidence ID:** `{result.raw_evidence_id}`")
    else:
        lines.append("- _(no evidence linked)_")
    lines.append("")

    lines.append("## Host / port / service summary")
    lines.append("")
    lines.append("| Host | Port | State | Service | Product | Version |")
    lines.append("|---|---|---|---|---|---|")
    for host in result.hosts:
        asset = host.primary_address or (host.hostnames[0] if host.hostnames else "?")
        if not host.ports:
            lines.append(f"| {asset} | — | {host.status or '—'} | — | — | — |")
            continue
        for port in host.ports:
            svc = port.service
            lines.append(
                "| {host} | {proto}/{pid} | {state} | {name} | {product} | {version} |".format(
                    host=asset,
                    proto=port.protocol,
                    pid=port.port_id,
                    state=port.state or "—",
                    name=(svc.name if svc else "—") or "—",
                    product=(svc.product if svc else "—") or "—",
                    version=(svc.version if svc else "—") or "—",
                )
            )
    lines.append("")

    nse_rows: list[str] = []
    for host in result.hosts:
        asset = host.primary_address or (host.hostnames[0] if host.hostnames else "?")
        for script in host.host_scripts:
            nse_rows.append(
                f"| {asset} | host | `{script.script_id}` | {_md_escape(script.output[:120])} |"
            )
        for port in host.ports:
            for script in port.scripts:
                nse_rows.append(
                    f"| {asset} | {port.protocol}/{port.port_id} | `{script.script_id}` | "
                    f"{_md_escape(script.output[:120])} |"
                )
    lines.append("## NSE highlights")
    lines.append("")
    if nse_rows:
        lines.append("| Host | Scope | Script | Output (truncated) |")
        lines.append("|---|---|---|---|")
        lines.extend(nse_rows)
    else:
        lines.append("_No NSE script results._")
    lines.append("")

    lines.append("## Findings (tool-observed)")
    lines.append("")
    if not findings:
        lines.append("_No findings generated._")
    else:
        lines.append("| Status | Category | Title | Asset | Location | Confidence |")
        lines.append("|---|---|---|---|---|---|")
        for f in findings:
            lines.append(
                f"| `{f.status.value}` | {f.category}/{f.subtype} | "
                f"{_md_escape(f.title)} | {_md_escape(f.asset)} | "
                f"`{f.location}` | {f.confidence:.2f} |"
            )
    lines.append("")
    return "\n".join(lines)


def _status_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        key = f.status.value
        counts[key] = counts.get(key, 0) + 1
    # Explicitly show confirmed is never present from this engine
    counts.setdefault(FindingStatus.CONFIRMED.value, 0)
    return counts


def _md_escape(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")
