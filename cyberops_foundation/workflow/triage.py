"""Deterministic AI triage — clearly non-authoritative, fact-vs-AI separated."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


class AiTriageError(ValueError):
    """Guardrail violation in AI triage envelope construction."""


@dataclass
class AiTriageReport:
    authoritative: bool = False
    generated_by: str = "ai_triage_v1"
    cannot_confirm_findings: bool = True
    executive_summary: str = ""
    prioritized_observations: list[dict[str, Any]] = field(default_factory=list)
    recommended_next_steps: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Hard invariants — never flip these even if callers mutate fields.
        data["authoritative"] = False
        data["cannot_confirm_findings"] = True
        data["generated_by"] = str(data.get("generated_by") or "ai_triage_v1")
        return data


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _severity_of(finding: dict[str, Any]) -> str:
    extra = finding.get("extra") or {}
    if isinstance(extra, dict) and extra.get("severity"):
        return str(extra["severity"]).lower()
    status = str(finding.get("status") or "").lower()
    if status == "suspected":
        return "high"
    subtype = str(finding.get("subtype") or "").lower()
    if "vuln" in subtype:
        return "high"
    if finding.get("category") == "network_service":
        return "medium"
    return "info"


class DeterministicAiTriage:
    """
    Produce a read-only triage envelope from tool-observed findings.

    Never mutates findings. Never claims CONFIRMED. Never executes commands.
    """

    def analyze(
        self,
        findings: list[dict[str, Any]],
        report_json: dict[str, Any],
        *,
        incomplete_scan: bool = False,
    ) -> AiTriageReport:
        warnings: list[str] = []
        if incomplete_scan:
            warnings.append(
                "Scan incomplete — triage based on partial host/port evidence only."
            )
        if report_json.get("incomplete_scan"):
            warnings.append("Report metadata marks incomplete_scan=true.")

        observations: list[dict[str, Any]] = []
        for f in findings:
            status = str(f.get("status") or "").lower()
            if status == "confirmed":
                raise AiTriageError(
                    "refusing to triage: finding claims CONFIRMED status "
                    f"(finding_id={f.get('finding_id')}); AI cannot confirm findings"
                )
            if status == "validated":
                raise AiTriageError(
                    "refusing to triage: finding claims VALIDATED status "
                    f"(finding_id={f.get('finding_id')}); AI cannot validate findings"
                )
            if status not in ("observed", "suspected", "duplicate"):
                # Skip closed/rejected; do not elevate.
                continue
            if status == "duplicate":
                continue
            sev = _severity_of(f)
            observations.append(
                {
                    "finding_id": f.get("finding_id"),
                    "status": status,
                    "severity": sev,
                    "title": f.get("title"),
                    "asset": f.get("asset"),
                    "location": f.get("location"),
                    "rationale": (
                        f"Tool-observed {status} fact "
                        f"({f.get('category')}/{f.get('subtype')}); "
                        "not operator-confirmed."
                    ),
                }
            )

        observations.sort(
            key=lambda o: (
                _SEVERITY_RANK.get(str(o.get("severity")), 99),
                str(o.get("finding_id") or ""),
            )
        )

        host_count = 0
        meta = report_json.get("scan") or report_json.get("metadata") or {}
        if isinstance(meta, dict):
            host_count = int(meta.get("hosts_up") or meta.get("hosts_count") or 0)
        if not host_count and isinstance(report_json.get("hosts"), list):
            host_count = len(report_json["hosts"])

        suspected_n = sum(1 for o in observations if o["status"] == "suspected")
        observed_n = sum(1 for o in observations if o["status"] == "observed")
        summary = (
            f"Deterministic triage of {len(observations)} tool-observed findings "
            f"({observed_n} observed, {suspected_n} suspected) across "
            f"~{host_count or 'unknown'} host(s). "
            "This envelope is non-authoritative and cannot confirm findings."
        )

        next_steps = [
            "Owner reviews suspected findings against raw evidence (SHA-256 vault object).",
            "Owner decides whether any finding warrants explicit confirmation ceremony.",
            "Do not treat AI prioritization as authorization to expand scope or escalate methods.",
        ]
        if incomplete_scan:
            next_steps.insert(
                0,
                "Re-run a complete governed scan before treating absences as negative evidence.",
            )
        if suspected_n:
            next_steps.append(
                "Investigate high/suspected NSE or vuln-tagged items first; keep status as suspected until operator confirms."
            )

        report = AiTriageReport(
            authoritative=False,
            generated_by="ai_triage_v1",
            cannot_confirm_findings=True,
            executive_summary=summary,
            prioritized_observations=observations,
            recommended_next_steps=next_steps,
            warnings=warnings,
        )
        # Final guard on the constructed object
        if report.authoritative or not report.cannot_confirm_findings:
            raise AiTriageError("internal invariant broken: triage must be non-authoritative")
        return report
