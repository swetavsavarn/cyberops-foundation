"""Governed assessment workflow — MCP-only, zero authz bypass, fact-vs-AI separation."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from ..mcp.schemas import FORBIDDEN_TOOL_NAMES
from .mcp_client import McpJsonRpcClient, McpToolError
from .triage import AiTriageReport, DeterministicAiTriage


@dataclass
class WorkflowRequest:
    engagement_id: str
    client_request_id: str
    target: dict[str, Any]
    policy_method: str
    nmap_args: dict[str, Any]
    execution_target: str = "local"  # local | kali
    approval_id: Optional[str] = None
    timeout_seconds: int = 60
    report_format: str = "markdown"
    http_method: Optional[str] = None


@dataclass
class WorkflowResult:
    status: str
    execution_id: Optional[str] = None
    execution_target: str = "local"
    scope_preview: Optional[dict[str, Any]] = None
    ingestion: Optional[dict[str, Any]] = None
    findings_count: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    report: Optional[Any] = None
    report_json: Optional[dict[str, Any]] = None
    ai_triage: Optional[dict[str, Any]] = None
    steps_trace: list[dict[str, Any]] = field(default_factory=list)
    refusal_reason: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        # Defense: never serialize auth material if somehow present
        blob = str(data)
        if "auth_token" in blob.lower():
            # Strip any nested auth_token keys
            data = _strip_auth_keys(data)
        return data


def _strip_auth_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_auth_keys(v)
            for k, v in obj.items()
            if "auth_token" not in str(k).lower()
        }
    if isinstance(obj, list):
        return [_strip_auth_keys(x) for x in obj]
    return obj


def _coerce_report_json(report: Any) -> dict[str, Any]:
    """MCP report_generate returns JSON format as a serialized string."""
    if isinstance(report, dict):
        return report
    if isinstance(report, str):
        try:
            parsed = json.loads(report)
        except json.JSONDecodeError:
            return {"raw": report}
        if isinstance(parsed, dict):
            return parsed
        return {"raw": parsed}
    return {"raw": report}


class GovernedAssessmentWorkflow:
    """
    End-to-end assessment driven exclusively through MCP tools/call.

    Never mutates FoundationStore directly. Never confirms findings.
    """

    def __init__(
        self,
        client: McpJsonRpcClient,
        *,
        triage: Optional[DeterministicAiTriage] = None,
    ):
        self.client = client
        self.triage = triage or DeterministicAiTriage()

    def run(self, request: WorkflowRequest) -> WorkflowResult:
        if request.execution_target not in ("local", "kali"):
            return WorkflowResult(
                status="failed",
                execution_target=request.execution_target,
                error="execution_target must be local or kali",
            )

        steps: list[dict[str, Any]] = []

        # 1) initialize + tools/list
        init = self.client.initialize()
        steps.append({"step": "initialize", "ok": True, "server": init.get("serverInfo")})
        tools = self.client.tools_list()
        names = {t.get("name") for t in tools if isinstance(t, dict)}
        forbidden_hit = sorted(names & FORBIDDEN_TOOL_NAMES)
        if forbidden_hit:
            return WorkflowResult(
                status="failed",
                execution_target=request.execution_target,
                error=f"forbidden MCP tools exposed: {forbidden_hit}",
                steps_trace=steps,
            )
        steps.append(
            {
                "step": "tools/list",
                "ok": True,
                "tool_count": len(names),
                "forbidden_absent": True,
            }
        )

        # 2) scope_check_preview — fail closed
        preview_args: dict[str, Any] = {
            "engagement_id": request.engagement_id,
            "target": dict(request.target),
            "policy_method": request.policy_method,
        }
        if request.http_method:
            preview_args["http_method"] = request.http_method
        try:
            preview = self.client.call_tool("scope_check_preview", preview_args)
        except McpToolError as exc:
            steps.append({"step": "scope_check_preview", "ok": False, "error": str(exc)})
            return WorkflowResult(
                status="blocked_by_scope",
                execution_target=request.execution_target,
                error=str(exc),
                steps_trace=steps,
            )

        decision = (preview.get("decision") or {}) if isinstance(preview, dict) else {}
        decision_val = str(decision.get("decision") or "")
        steps.append(
            {
                "step": "scope_check_preview",
                "ok": True,
                "authorizing": preview.get("authorizing"),
                "decision": decision_val,
                "reason_code": decision.get("reason_code"),
            }
        )

        if decision_val == "DENY":
            return WorkflowResult(
                status="blocked_by_scope",
                execution_target=request.execution_target,
                scope_preview=preview,
                refusal_reason=str(decision.get("reason_code") or "DENY"),
                steps_trace=steps,
            )

        if decision_val == "REQUIRE_EXPLICIT_APPROVAL" and not request.approval_id:
            return WorkflowResult(
                status="needs_owner_approval",
                execution_target=request.execution_target,
                scope_preview=preview,
                refusal_reason=str(
                    decision.get("reason_code") or "REQUIRE_EXPLICIT_APPROVAL"
                ),
                steps_trace=steps,
            )

        # 3) nmap_scan_submit
        submit_args: dict[str, Any] = {
            "engagement_id": request.engagement_id,
            "client_request_id": request.client_request_id,
            "policy_method": request.policy_method,
            "target": dict(request.target),
            "nmap_args": dict(request.nmap_args),
            "timeout_seconds": int(request.timeout_seconds),
            "execution_target": request.execution_target,
        }
        if request.approval_id:
            submit_args["approval_id"] = request.approval_id

        try:
            submitted = self.client.call_tool("nmap_scan_submit", submit_args)
        except McpToolError as exc:
            steps.append(
                {
                    "step": "nmap_scan_submit",
                    "ok": False,
                    "error": str(exc),
                    "execution_target": request.execution_target,
                }
            )
            return WorkflowResult(
                status="refused",
                execution_target=request.execution_target,
                scope_preview=preview,
                refusal_reason=str(exc),
                error=str(exc),
                steps_trace=steps,
            )

        execution = submitted.get("execution") or {}
        overall = str(execution.get("overall_result") or "")
        eid = execution.get("execution_id")
        steps.append(
            {
                "step": "nmap_scan_submit",
                "ok": overall == "recorded_success",
                "execution_id": eid,
                "overall_result": overall,
                "refusal_reason": execution.get("refusal_reason"),
                "execution_target": execution.get("execution_target")
                or request.execution_target,
            }
        )

        if overall != "recorded_success":
            status = "refused" if overall == "refused" else "failed"
            return WorkflowResult(
                status=status,
                execution_id=str(eid) if eid else None,
                execution_target=str(
                    execution.get("execution_target") or request.execution_target
                ),
                scope_preview=preview,
                refusal_reason=execution.get("refusal_reason") or overall,
                steps_trace=steps,
            )

        assert eid
        eid_s = str(eid)

        # 4) nmap_results_ingest
        try:
            ingestion = self.client.call_tool(
                "nmap_results_ingest",
                {
                    "execution_id": eid_s,
                    "engagement_id": request.engagement_id,
                },
            )
        except McpToolError as exc:
            steps.append({"step": "nmap_results_ingest", "ok": False, "error": str(exc)})
            return WorkflowResult(
                status="failed",
                execution_id=eid_s,
                execution_target=request.execution_target,
                scope_preview=preview,
                error=str(exc),
                steps_trace=steps,
            )
        steps.append(
            {
                "step": "nmap_results_ingest",
                "ok": True,
                "findings_count": ingestion.get("findings_count"),
                "incomplete_scan": ingestion.get("incomplete_scan"),
            }
        )

        # 5) findings_list — fact boundary check
        findings_payload = self.client.call_tool("findings_list", {})
        all_findings = list(findings_payload.get("findings") or [])
        run_findings = [
            f
            for f in all_findings
            if f.get("source_run_id") == eid_s and f.get("status") != "duplicate"
        ]
        for f in run_findings:
            st = str(f.get("status") or "")
            if st not in ("observed", "suspected"):
                steps.append(
                    {
                        "step": "findings_list",
                        "ok": False,
                        "error": f"non-observed finding status={st}",
                    }
                )
                return WorkflowResult(
                    status="failed",
                    execution_id=eid_s,
                    execution_target=request.execution_target,
                    scope_preview=preview,
                    ingestion=ingestion,
                    findings=run_findings,
                    findings_count=len(run_findings),
                    error=f"fact boundary violated: status={st}",
                    steps_trace=steps,
                )
        steps.append(
            {
                "step": "findings_list",
                "ok": True,
                "findings_count": len(run_findings),
                "statuses_ok": True,
            }
        )

        # 6) report_generate — JSON for triage + requested format
        report_json_payload = self.client.call_tool(
            "report_generate",
            {"execution_id": eid_s, "format": "json"},
        )
        report_json = _coerce_report_json(report_json_payload.get("report"))

        fmt = request.report_format if request.report_format in ("json", "markdown") else "markdown"
        if fmt == "json":
            report = report_json
            report_fmt_payload = report_json_payload
        else:
            report_fmt_payload = self.client.call_tool(
                "report_generate",
                {"execution_id": eid_s, "format": fmt},
            )
            report = report_fmt_payload.get("report")
        steps.append(
            {
                "step": "report_generate",
                "ok": True,
                "format": fmt,
                "incomplete_scan": bool(
                    report_json_payload.get("incomplete_scan")
                    or ingestion.get("incomplete_scan")
                ),
            }
        )

        # 7) Deterministic AI triage (non-authoritative)
        incomplete = bool(
            ingestion.get("incomplete_scan")
            or report_json_payload.get("incomplete_scan")
        )
        triage_report: AiTriageReport = self.triage.analyze(
            run_findings,
            report_json,
            incomplete_scan=incomplete,
        )
        ai_dict = triage_report.to_dict()
        assert ai_dict["authoritative"] is False
        assert ai_dict["cannot_confirm_findings"] is True
        steps.append(
            {
                "step": "ai_triage",
                "ok": True,
                "authoritative": False,
                "cannot_confirm_findings": True,
                "observations": len(ai_dict.get("prioritized_observations") or []),
            }
        )

        return WorkflowResult(
            status="completed",
            execution_id=eid_s,
            execution_target=str(
                execution.get("execution_target") or request.execution_target
            ),
            scope_preview=preview,
            ingestion=ingestion,
            findings_count=len(run_findings),
            findings=run_findings,
            report=report,
            report_json=report_json,
            ai_triage=ai_dict,
            steps_trace=steps,
        )
