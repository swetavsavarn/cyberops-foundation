"""Governed Kali execution coordinator — zero authz bypass."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ...schema import new_id, utc_now
from ...scope_schema import EvaluateRequest, PolicyDecisionType
from ...store import FoundationStore
from ..intent import ExecutionIntent
from ..spool import ensure_spool, resolve_confined_spool_dir
from .adapter import NmapKaliAdapter
from .config import KaliSshConfig
from .transport import KaliExecResult, KaliSshTransport, KaliTransportError


@dataclass
class KaliGovernedResult:
    execution_id: str
    overall_result: str
    refusal_reason: Optional[str] = None
    transport: Optional[KaliExecResult] = None
    local_xml_path: Optional[str] = None
    decision_id: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)


class KaliExecutionCoordinator:
    """
    Owner-governed bridge: validate → scope/approval evaluate → SSH allowlisted run.

    Never bypasses FoundationStore.evaluate_and_record. Never exposes shell.
    """

    def __init__(
        self,
        store: FoundationStore,
        kali_config: KaliSshConfig,
        *,
        adapter: Optional[NmapKaliAdapter] = None,
        transport: Optional[KaliSshTransport] = None,
        remote_nmap: str = "/usr/bin/nmap",
    ):
        kali_config.validate()
        if remote_nmap not in kali_config.allowed_remote_binaries:
            raise KaliTransportError(
                f"remote_nmap not in allowed_remote_binaries: {remote_nmap!r}"
            )
        self.store = store
        self.config = kali_config
        self.adapter = adapter or NmapKaliAdapter()
        self.transport = transport or KaliSshTransport(kali_config)
        self.remote_nmap = remote_nmap

    def submit(
        self,
        intent: ExecutionIntent,
        *,
        execution_id: Optional[str] = None,
        fetch_xml: bool = True,
    ) -> KaliGovernedResult:
        if intent.tool_id != self.adapter.tool_id:
            raise ValueError("KaliExecutionCoordinator requires tool_id=nmap_kali")

        # 1) Typed validation + S1-B policy-method smuggling guard (pre-SSH).
        try:
            self.adapter.validate(intent)
            built = self.adapter.build(intent, remote_executable=self.remote_nmap)
        except ValueError as exc:
            eid = execution_id or new_id("exec")
            self.store.audit(
                "kali_exec_refused",
                "execution",
                eid,
                {"reason": "validation_error", "message": str(exc)},
            )
            return KaliGovernedResult(
                execution_id=eid,
                overall_result="refused",
                refusal_reason="validation_error",
                details={"message": str(exc)},
            )

        eid = execution_id or new_id("exec")

        # 2) Owner scope / approval gate — identical fail-closed path as router.
        config = self.store.get_active_scope_config(intent.engagement_id)
        if config is None:
            self.store.audit(
                "kali_exec_refused",
                "execution",
                eid,
                {"reason": "no_active_scope"},
            )
            return KaliGovernedResult(
                execution_id=eid,
                overall_result="refused",
                refusal_reason="no_active_scope",
            )

        req = EvaluateRequest(
            target=intent.target,
            policy_method=intent.policy_method,
            http_method=intent.http_method,
            action={
                "tool_id": intent.tool_id,
                "args_canonical": built.args_canonical,
                "execution_target": "kali_ssh",
            },
            evaluation_time=utc_now(),
            approval_id=intent.approval_id,
        )
        decision = self.store.evaluate_and_record(config, req)
        if decision.decision != PolicyDecisionType.ALLOW:
            self.store.audit(
                "kali_exec_refused",
                "execution",
                eid,
                {
                    "reason": decision.reason_code,
                    "decision_id": decision.decision_id,
                    "ssh_calls": 0,
                },
            )
            return KaliGovernedResult(
                execution_id=eid,
                overall_result="refused",
                refusal_reason=decision.reason_code,
                decision_id=decision.decision_id,
            )

        # 3) Confined local spool work dir for retrieved nmap.xml
        ensure_spool(self.store.root, eid)
        spool_confined = resolve_confined_spool_dir(
            self.store.root, eid, f"spool/execution/{eid}"
        )
        work = spool_confined / "work"
        work.mkdir(parents=True, exist_ok=True)

        self.store.audit(
            "kali_exec_started",
            "execution",
            eid,
            {
                "decision_id": decision.decision_id,
                "host": self.config.host,
                "user": self.config.user,
                "args_canonical": built.args_canonical,
                # Never log identity_file / known_hosts paths in clear detail beyond basename
                "identity_file_basename": Path(self.config.identity_file).name,
            },
        )

        # 4) Allowlisted remote execution — fetch nmap.xml unless caller disables it
        # or the built invocation is explicitly normal (non-XML) output.
        output_mode = built.args_canonical.get("output_mode")
        need_xml = bool(fetch_xml) and output_mode != "normal"

        try:
            transport_result = self.transport.run_allowlisted(
                eid,
                list(built.argv),
                timeout_seconds=int(intent.timeout_seconds or 60),
                local_work_dir=work,
                fetch_xml=need_xml,
            )
        except KaliTransportError as exc:
            self.store.audit(
                "kali_exec_finished",
                "execution",
                eid,
                {"status": "failed", "error": str(exc)},
            )
            return KaliGovernedResult(
                execution_id=eid,
                overall_result="failed",
                refusal_reason=None,
                decision_id=decision.decision_id,
                details={"error": str(exc)},
            )

        overall = "recorded_success" if transport_result.ok else (
            "cancelled" if transport_result.status == "timeout" else "failed"
        )
        self.store.audit(
            "kali_exec_finished",
            "execution",
            eid,
            {
                "status": transport_result.status,
                "exit_code": transport_result.exit_code,
                "xml_fetched": transport_result.xml_fetched,
                "timed_out": transport_result.timed_out,
            },
        )
        if transport_result.timed_out:
            self.store.audit(
                "kali_exec_cancelled",
                "execution",
                eid,
                {"reason": "timeout"},
            )

        return KaliGovernedResult(
            execution_id=eid,
            overall_result=overall,
            decision_id=decision.decision_id,
            transport=transport_result,
            local_xml_path=transport_result.local_xml_path,
            details={"spool_work": str(work)},
        )

    def cancel(self, execution_id: str) -> dict[str, Any]:
        result = self.transport.cancel_remote(execution_id)
        self.store.audit(
            "kali_exec_cancelled",
            "execution",
            execution_id,
            {"transport": {k: v for k, v in result.items() if k != "stderr"}},
        )
        return result
