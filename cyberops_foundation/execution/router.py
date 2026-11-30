"""Internal ExecutionRouter (Phase 4E-2B) — not exported in package __all__."""

from __future__ import annotations

import json
import secrets
import subprocess
import threading
from pathlib import Path
from typing import Any, Optional

from ..approvals import compute_action_fingerprint
from ..schema import new_id, utc_now
from ..scope_schema import EvaluateRequest, PolicyDecisionType, TargetRef
from ..store import FoundationStore
from .adapters.nmap_host import NmapHostAdapter
from .digest import invocation_digest, sha256_hex
from .host_runner import HostLocalRunner
from .integrity import IntegrityError, inspect_file, pid_alive, process_start_identity
from .intent import ExecutionConfig, ExecutionIntent
from .redact import SecretArgumentError
from .spool import ensure_spool, read_json, spool_dir


class ExecutionError(RuntimeError):
    pass


class ExecutionRouter:
    """Host-local execution orchestrator. Internal use only."""

    def __init__(self, store: FoundationStore, config: ExecutionConfig):
        self.store = store
        self.config = config
        self._runner = HostLocalRunner()
        self._adapters = {
            "nmap": NmapHostAdapter(),
        }
        # Live supervisor handles for operator cancellation (execution_id -> handle).
        self._live_lock = threading.Lock()
        self._live: dict[str, dict[str, Any]] = {}

    def submit(self, intent: ExecutionIntent) -> dict[str, Any]:
        self.store._ensure_open()
        try:
            intent.validate_no_secrets()
        except SecretArgumentError as exc:
            raise ExecutionError(str(exc)) from exc

        existing = self.store._execution_get_by_client_request(
            intent.engagement_id, intent.client_request_id
        )
        if existing and existing["state"] not in ("accepted",):
            return existing

        adapter = self._adapters.get(intent.tool_id)
        if not adapter:
            raise ExecutionError(f"unknown tool_id: {intent.tool_id}")

        exe_path = self.config.tool_executables.get(intent.tool_id)
        if not exe_path:
            raise ExecutionError(f"no allowlisted executable for {intent.tool_id}")

        prefixes = list(self.config.trusted_owner_writable_prefixes)
        if not prefixes:
            raise ExecutionError("trusted_owner_writable_prefixes required")

        if self.config.python_executable not in self.config.trusted_python_paths:
            raise ExecutionError("python_executable not on trusted allowlist")
        try:
            py_id = inspect_file(
                self.config.python_executable,
                require_executable=True,
                allow_owner_writable=True,
                trusted_owner_writable_prefixes=prefixes,
            )
        except IntegrityError as exc:
            raise ExecutionError(f"python integrity: {exc}") from exc

        try:
            tool_id = inspect_file(
                exe_path,
                require_executable=True,
                allow_owner_writable=True,
                trusted_owner_writable_prefixes=prefixes,
            )
        except IntegrityError as exc:
            raise ExecutionError(f"tool integrity: {exc}") from exc

        # Build argv only — no subprocess probes (H1).
        built = adapter.build(intent, tool_id.abs_path)
        built.argv = [tool_id.realpath, *built.argv[1:]]
        built.tool_version_resolved = f"sha256:{tool_id.content_sha256[:16]}"

        import cyberops_foundation.execution.supervisor as sup_mod

        sup_path = Path(sup_mod.__file__).resolve()
        try:
            sup_bytes = sup_path.read_bytes()
        except OSError as exc:
            raise ExecutionError(f"supervisor module unreadable: {exc}") from exc
        if sup_path.stat().st_mode & 0o022:
            raise ExecutionError("supervisor module group/world-writable")
        sup_hash = sha256_hex(sup_bytes)

        cwd_policy = {"mode": "ephemeral_job_dir"}
        env_fp = sha256_hex(
            json.dumps(
                {"profile": self.config.env_profile_id, "PATH": "/usr/bin:/bin"},
                sort_keys=True,
            )
        )
        runner_fp = sha256_hex(
            json.dumps(
                {
                    "runner_id": self.config.runner_id,
                    "host": "local",
                    "python": py_id.realpath,
                },
                sort_keys=True,
            )
        )

        inv_spec = {
            "tool_id": intent.tool_id,
            "adapter_id": adapter.adapter_id,
            "adapter_version": adapter.adapter_version,
            "tool_version_resolved": built.tool_version_resolved,
            "executable_abs_path": tool_id.abs_path,
            "executable_realpath": tool_id.realpath,
            "executable_content_sha256": tool_id.content_sha256,
            "runner_id": self.config.runner_id,
            "runner_endpoint_fingerprint": runner_fp,
            "env_profile_id": self.config.env_profile_id,
            "env_profile_fingerprint": env_fp,
            "cwd_policy": cwd_policy,
            "timeout_seconds": intent.timeout_seconds,
            "argv": built.argv,
            "python_realpath": py_id.realpath,
            "python_identity": py_id.content_sha256,
            "supervisor_module": self.config.supervisor_module,
            "supervisor_import_path": str(sup_path),
            "supervisor_content_sha256": sup_hash,
        }
        inv_digest = invocation_digest(inv_spec)

        target_dict = {
            "hostname": intent.target.hostname,
            "ip": intent.target.ip,
            "url": intent.target.url,
            "protocol": intent.target.protocol,
            "port": intent.target.port,
            "transport": intent.target.transport,
        }
        action = {
            "execution": "tool_run",
            "tool_id": intent.tool_id,
            "adapter_id": adapter.adapter_id,
            "adapter_version": adapter.adapter_version,
            "runner_id": self.config.runner_id,
            "runner_endpoint_fingerprint": runner_fp,
            "executable_abs_path": tool_id.abs_path,
            "executable_realpath": tool_id.realpath,
            "executable_content_sha256": tool_id.content_sha256,
            "tool_version_resolved": built.tool_version_resolved,
            "env_profile_id": self.config.env_profile_id,
            "env_profile_fingerprint": env_fp,
            "cwd_policy": cwd_policy,
            "timeout_seconds": intent.timeout_seconds,
            "args_canonical": built.args_canonical,
            "target": target_dict,
            "policy_method": intent.policy_method,
            "http_method": intent.http_method,
            "invocation_digest": inv_digest,
            "python_realpath": py_id.realpath,
            "supervisor_content_sha256": sup_hash,
        }
        action_fp = compute_action_fingerprint(action)

        execution_id = new_id("exec")
        now = utc_now().isoformat()
        capture_limits = {
            "stdout_max_bytes": intent.capture.stdout_max_bytes,
            "stderr_max_bytes": intent.capture.stderr_max_bytes,
            "require_full_stdout": intent.capture.require_full_stdout,
            "require_full_stderr": intent.capture.require_full_stderr,
        }
        evidence_req = {
            "capture_stdout": intent.evidence.capture_stdout,
            "capture_stderr": intent.evidence.capture_stderr,
            "store_evidence": intent.evidence.store_evidence,
            "artifact_globs": list(intent.evidence.artifact_globs),
        }

        row = {
            "execution_id": execution_id,
            "engagement_id": intent.engagement_id,
            "client_request_id": intent.client_request_id,
            "state": "spawn_reserved",
            "process_status": "not_started",
            "capture_status": "pending",
            "artifact_status": "not_required"
            if not evidence_req["artifact_globs"]
            else "pending",
            "evidence_status": "pending" if evidence_req["store_evidence"] else "not_required",
            "audit_status": "pending",
            "overall_result": "pending",
            "tool_id": intent.tool_id,
            "adapter_id": adapter.adapter_id,
            "adapter_version": adapter.adapter_version,
            "tool_version_resolved": built.tool_version_resolved,
            "executable_abs_path": tool_id.abs_path,
            "executable_realpath": tool_id.realpath,
            "executable_content_sha256": tool_id.content_sha256,
            "runner_id": self.config.runner_id,
            "runner_endpoint_fingerprint": runner_fp,
            "env_profile_id": self.config.env_profile_id,
            "env_profile_fingerprint": env_fp,
            "cwd_policy_json": json.dumps(cwd_policy, sort_keys=True),
            "policy_method": intent.policy_method,
            "target_json": json.dumps(target_dict, sort_keys=True),
            "http_method": intent.http_method,
            "args_canonical_json": json.dumps(built.args_canonical, sort_keys=True),
            "evidence_requirements_json": json.dumps(evidence_req, sort_keys=True),
            "capture_limits_json": json.dumps(capture_limits, sort_keys=True),
            "timeout_seconds": int(intent.timeout_seconds),
            "invocation_digest": inv_digest,
            "action_fingerprint": action_fp,
            "scope_hash": "",
            "approval_id": intent.approval_id,
            "argv_canonical_json": json.dumps(built.argv, sort_keys=True),
            "python_abs": py_id.abs_path,
            "python_realpath": py_id.realpath,
            "python_identity": py_id.content_sha256,
            "supervisor_module": self.config.supervisor_module,
            "supervisor_import_path": str(sup_path),
            "supervisor_content_sha256": sup_hash,
            "process_marker": execution_id,
            "supervisor_run_token": secrets.token_hex(16),
            "spool_path_rel": f"spool/execution/{execution_id}",
            "created_at": now,
            "updated_at": now,
        }

        config = self.store.get_active_scope_config(intent.engagement_id)
        if not config:
            raise ExecutionError("no active scope config for engagement")
        row["scope_hash"] = config.config_hash

        # Owner scope rate limits (intent cannot override).
        scope_max = config.rate_limits.max_concurrency
        effective_max = self.config.max_active_per_engagement
        if scope_max is not None:
            effective_max = min(effective_max, int(scope_max))
        if effective_max < 1:
            effective_max = 1
        scope_rps = config.rate_limits.requests_per_second

        status, reserved = self.store._execution_reserve_or_busy(
            row,
            max_active_per_engagement=effective_max,
            requests_per_second=scope_rps,
        )
        if status == "busy":
            return {
                "execution_id": None,
                "engagement_id": intent.engagement_id,
                "client_request_id": intent.client_request_id,
                "state": "refused",
                "overall_result": "refused",
                "refusal_reason": "engagement_busy",
            }
        if status == "rate_limited":
            return {
                "execution_id": None,
                "engagement_id": intent.engagement_id,
                "client_request_id": intent.client_request_id,
                "state": "refused",
                "overall_result": "refused",
                "refusal_reason": "rate_limited",
            }
        if status == "existing":
            assert reserved is not None
            return reserved
        assert reserved is not None
        execution_id = reserved["execution_id"]
        run_token = reserved["supervisor_run_token"]

        # Authz #1 — no tool child may have been launched yet.
        et = utc_now()
        req = EvaluateRequest(
            target=intent.target,
            policy_method=intent.policy_method,
            http_method=intent.http_method,
            action=action,
            evaluation_time=et,
            approval_id=intent.approval_id,
        )
        decision = self.store.evaluate_and_record(config, req)
        if decision.decision != PolicyDecisionType.ALLOW:
            self.store._execution_transition(
                execution_id,
                {"spawn_reserved"},
                "refused",
                overall_result="refused",
                refusal_reason=decision.reason_code,
                process_status="not_started",
                audit_status="complete",
                decision_id_accept=decision.decision_id,
                finalized_at=utc_now().isoformat(),
            )
            self.store.audit(
                "execution_refused",
                "execution",
                execution_id,
                {"reason": decision.reason_code},
            )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        self.store._execution_update(
            execution_id, decision_id_accept=decision.decision_id
        )

        claimed = self.store._execution_transition(
            execution_id,
            {"spawn_reserved"},
            "spawn_claimed",
            process_status="starting",
        )
        if not claimed:
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        spool = ensure_spool(self.store.root, execution_id)

        launch_python = py_id.abs_path
        sup_argv = [
            "-m",
            self.config.supervisor_module,
            "--spool",
            str(spool),
            "--execution-id",
            execution_id,
            "--run-token",
            run_token,
            "--expected-python-realpath",
            py_id.realpath,
            "--expected-python-sha256",
            py_id.content_sha256,
            "--expected-supervisor-sha256",
            sup_hash,
            "--expected-exec-realpath",
            tool_id.realpath,
            "--expected-exec-sha256",
            tool_id.content_sha256,
            "--argv-json",
            json.dumps(built.argv),
            "--timeout-seconds",
            str(intent.timeout_seconds),
            "--stdout-max",
            str(intent.capture.stdout_max_bytes),
            "--stderr-max",
            str(intent.capture.stderr_max_bytes),
            "--expected-invocation-digest",
            inv_digest,
        ]
        for pref in prefixes:
            sup_argv.extend(["--trusted-ow-prefix", pref])

        env = self._runner.build_supervisor_env(
            pythonpath_root=self._runner.package_root_for_pythonpath(),
            extra={"TMPDIR": str(spool)},
        )

        try:
            proc = self._runner.start_supervisor(
                python_abs=launch_python,
                argv=sup_argv,
                env=env,
                cwd=spool,
            )
        except Exception as exc:
            self.store._execution_transition(
                execution_id,
                {"spawn_claimed"},
                "indeterminate",
                overall_result="indeterminate",
                error_summary=f"supervisor_popen_failed: {exc}",
                process_status="indeterminate",
                finalized_at=utc_now().isoformat(),
            )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        self.store._execution_transition(
            execution_id,
            {"spawn_claimed"},
            "spawning",
            pid=proc.pid,
            process_status="supervisor_started",
        )
        with self._live_lock:
            self._live[execution_id] = {
                "proc": proc,
                "run_token": run_token,
                "spool": spool,
            }

        try:
            assert proc.stdout is not None and proc.stdin is not None and proc.stderr is not None
            ready_line = proc.stdout.readline()
            if not ready_line:
                try:
                    _out, err = proc.communicate(timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    err = ""
                    try:
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                result = read_json(spool / "result.json")
                if result and "exit_code" in result and result.get("exit_code") is not None:
                    return self._finalize_from_result(
                        execution_id, intent, result, decision_spawn=None
                    )
                err_s = (err or "")[:500]
                self.store._execution_transition(
                    execution_id,
                    {"spawning", "spawn_claimed"},
                    "indeterminate",
                    overall_result="indeterminate",
                    error_summary=(
                        f"no_ready_from_supervisor:{err_s}"
                        if err_s
                        else "no_ready_from_supervisor"
                    ),
                    process_status="indeterminate",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            def _abort_supervisor(reason: str) -> None:
                assert proc.stdin is not None
                try:
                    proc.stdin.write(
                        json.dumps({"type": "ABORT", "reason": reason}, sort_keys=True)
                        + "\n"
                    )
                    proc.stdin.flush()
                except Exception:
                    pass
                try:
                    proc.communicate(timeout=30)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

            try:
                ready = json.loads(ready_line)
            except json.JSONDecodeError:
                _abort_supervisor("malformed_ready")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "failed",
                    overall_result="failed",
                    error_summary="malformed_ready",
                    process_status="failed",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            if (
                ready.get("type") != "READY"
                or ready.get("run_token") != run_token
                or ready.get("execution_id") != execution_id
            ):
                _abort_supervisor("bad_ready")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "failed",
                    overall_result="failed",
                    error_summary="ready_mismatch",
                    process_status="failed",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            if (
                ready.get("executable_content_sha256") != tool_id.content_sha256
                or ready.get("executable_realpath") != tool_id.realpath
                or ready.get("argv") != built.argv
            ):
                _abort_supervisor("ready_digest_mismatch")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "failed",
                    overall_result="failed",
                    error_summary="ready_digest_mismatch",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            # Honor cancel requested before final authorization / spawn.
            cur_cancel = self.store._execution_get(execution_id)
            if cur_cancel and cur_cancel.get("cancel_requested_at"):
                _abort_supervisor("cancel_before_spawn")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "cancelled",
                    overall_result="cancelled",
                    cancel_outcome="cancelled_before_spawn",
                    cancelled_at=utc_now().isoformat(),
                    process_status="cancelled",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            # Authz #2 — final gate immediately before SPAWN_PERMIT.
            config2 = self.store.get_active_scope_config(intent.engagement_id)
            if not config2 or config2.config_hash != config.config_hash:
                _abort_supervisor("scope_changed")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "refused",
                    overall_result="refused",
                    refusal_reason="scope_hash_mismatch",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            et2 = utc_now()
            req2 = EvaluateRequest(
                target=intent.target,
                policy_method=intent.policy_method,
                http_method=intent.http_method,
                action=action,
                evaluation_time=et2,
                approval_id=intent.approval_id,
            )
            decision2 = self.store.evaluate_and_record(config2, req2)
            if decision2.decision != PolicyDecisionType.ALLOW:
                _abort_supervisor(str(decision2.reason_code))
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "refused",
                    overall_result="refused",
                    refusal_reason=decision2.reason_code,
                    decision_id_spawn=decision2.decision_id,
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            # Re-bind: persisted invocation must still match what we will permit.
            bound = self.store._execution_get(execution_id)
            if not bound or bound.get("invocation_digest") != inv_digest:
                _abort_supervisor("invocation_digest_mismatch")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "failed",
                    overall_result="failed",
                    error_summary="invocation_digest_mismatch",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            if bound.get("cancel_requested_at"):
                _abort_supervisor("cancel_before_permit")
                self.store._execution_transition(
                    execution_id,
                    {"spawning"},
                    "cancelled",
                    overall_result="cancelled",
                    cancel_outcome="cancelled_before_spawn",
                    cancelled_at=utc_now().isoformat(),
                    process_status="cancelled",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            proc.stdin.write(
                json.dumps(
                    {
                        "type": "SPAWN_PERMIT",
                        "run_token": run_token,
                        "decision_id": decision2.decision_id,
                        "invocation_digest": inv_digest,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            proc.stdin.flush()

            self.store._execution_transition(
                execution_id,
                {"spawning"},
                "running",
                process_status="running",
                decision_id_spawn=decision2.decision_id,
            )

            try:
                proc.communicate(timeout=intent.timeout_seconds + 120)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=10)
                except Exception:
                    pass

            result = read_json(spool / "result.json")
            if not result:
                self.store._execution_transition(
                    execution_id,
                    {"running", "spawning"},
                    "indeterminate",
                    overall_result="indeterminate",
                    error_summary="missing_result_json",
                    process_status="indeterminate",
                    finalized_at=utc_now().isoformat(),
                )
                out = self.store._execution_get(execution_id)
                assert out is not None
                return out

            return self._finalize_from_result(
                execution_id, intent, result, decision_spawn=decision2.decision_id
            )
        finally:
            with self._live_lock:
                self._live.pop(execution_id, None)

    def _finalize_from_result(
        self,
        execution_id: str,
        intent: ExecutionIntent,
        result: dict[str, Any],
        decision_spawn: Optional[str],
    ) -> dict[str, Any]:
        moved = self.store._execution_transition(
            execution_id,
            {"running", "spawning", "spawn_claimed"},
            "finalize_pending",
            process_status="exited"
            if result.get("exit_code") is not None
            else "indeterminate",
            exit_code=result.get("exit_code"),
            capture_truncated=1
            if result.get("stdout_truncated") or result.get("stderr_truncated")
            else 0,
        )
        if not moved:
            # Already finalize_pending or terminal — only continue if still pending.
            cur = self.store._execution_get(execution_id)
            assert cur is not None
            if cur["state"] != "finalize_pending":
                return cur

        capture_status = "complete"
        if result.get("stdout_truncated") or result.get("stderr_truncated"):
            capture_status = "truncated"

        if result.get("error") and result.get("exit_code") is None:
            err = str(result.get("error"))
            if "cancelled" in err:
                overall = "cancelled"
            elif "indeterminate" in err:
                overall = "indeterminate"
            else:
                overall = "failed"
            extra: dict[str, Any] = {
                "overall_result": overall,
                "capture_status": capture_status,
                "audit_status": "complete",
                "error_summary": err,
                "finalized_at": utc_now().isoformat(),
            }
            if overall == "cancelled":
                extra["cancel_outcome"] = "cancelled_before_spawn"
                extra["cancelled_at"] = utc_now().isoformat()
                extra["process_status"] = "cancelled"
            ok = self.store._execution_transition(
                execution_id,
                {"finalize_pending"},
                overall,
                **extra,
            )
            if ok:
                self.store.audit(
                    "execution_finished",
                    "execution",
                    execution_id,
                    {"overall_result": overall},
                )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        exit_code = result.get("exit_code")
        timed_out = bool(result.get("timed_out"))
        cancelled = bool(result.get("cancelled"))
        process_ok = exit_code == 0 and not timed_out and not cancelled

        req_full_out = intent.capture.require_full_stdout and intent.evidence.capture_stdout
        req_full_err = intent.capture.require_full_stderr and intent.evidence.capture_stderr
        trunc_out = bool(result.get("stdout_truncated"))
        trunc_err = bool(result.get("stderr_truncated"))
        required_trunc_violation = (req_full_out and trunc_out) or (
            req_full_err and trunc_err
        )
        optional_trunc = (trunc_out or trunc_err) and not required_trunc_violation

        evidence_status = "not_required"
        if intent.evidence.store_evidence:
            try:
                self._store_evidence(execution_id, intent)
                evidence_status = "complete"
            except Exception as exc:
                evidence_status = "failed"
                self.store._execution_update(
                    execution_id,
                    error_summary=f"evidence_failed: {exc}",
                )

        try:
            self.store.audit(
                "execution_finished",
                "execution",
                execution_id,
                {
                    "exit_code": exit_code,
                    "timed_out": timed_out,
                    "cancelled": cancelled,
                    "capture_status": capture_status,
                },
            )
            audit_status = "complete"
        except Exception:
            audit_status = "failed"

        if cancelled:
            overall = "cancelled"
        elif result.get("exit_code") is None and result.get("error"):
            overall = "failed"
        elif timed_out:
            overall = "failed"
        elif not process_ok:
            overall = "failed"
        elif required_trunc_violation:
            overall = "failed"
        elif evidence_status == "failed" or audit_status == "failed":
            overall = "failed"
        elif optional_trunc:
            overall = "completed_with_warnings"
        else:
            overall = "recorded_success"

        if cancelled:
            proc_status = "cancelled"
        elif timed_out:
            proc_status = "timed_out"
        else:
            proc_status = "exited"

        fin_fields: dict[str, Any] = {
            "overall_result": overall,
            "process_status": proc_status,
            "capture_status": capture_status,
            "evidence_status": evidence_status,
            "audit_status": audit_status,
            "artifact_status": "not_required",
            "finalized_at": utc_now().isoformat(),
            "decision_id_spawn": decision_spawn,
        }
        if cancelled:
            fin_fields["cancel_outcome"] = "terminated"
            fin_fields["cancelled_at"] = utc_now().isoformat()

        ok = self.store._execution_transition(
            execution_id,
            {"finalize_pending"},
            overall,
            **fin_fields,
        )
        if not ok:
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out
        out = self.store._execution_get(execution_id)
        assert out is not None
        return out

    def _store_evidence(self, execution_id: str, intent: ExecutionIntent) -> None:
        from ..schema import EvidenceKind

        spool = spool_dir(self.store.root, execution_id)
        stdout_p = spool / "stdout.part"
        if intent.evidence.capture_stdout and stdout_p.is_file() and self.store.vault:
            meta = self.store.vault.store_bytes(
                stdout_p.read_bytes(),
                kind=EvidenceKind.RAW_TOOL_OUTPUT,
                source_tool=intent.tool_id,
                metadata={"execution_id": execution_id, "stream": "stdout"},
            )
            self.store.add_evidence(meta)

    def cancel(self, execution_id: str) -> dict[str, Any]:
        """
        Request cancellation of an exact execution_id.

        Never claims success unless termination is verified via supervisor result
        or a pre-spawn abort. Wrong IDs fail closed.
        """
        self.store._ensure_open()
        req = self.store._execution_request_cancel(execution_id)
        if req["status"] == "not_found":
            raise ExecutionError("execution not found")
        if req["status"] == "already_terminal":
            return {
                "execution_id": execution_id,
                "cancel_status": "already_terminal",
                "state": req.get("state"),
                "overall_result": req.get("overall_result"),
            }
        if req["status"] == "already_requested":
            # Re-signal live supervisor if still present; do not claim new request.
            with self._live_lock:
                handle = self._live.get(execution_id)
            signaled = False
            if handle:
                try:
                    (handle["spool"] / "cancel.request").write_text(
                        utc_now().isoformat(), encoding="utf-8"
                    )
                    if handle["proc"].stdin is not None:
                        handle["proc"].stdin.write(
                            json.dumps(
                                {
                                    "type": "CANCEL",
                                    "run_token": handle["run_token"],
                                    "execution_id": execution_id,
                                },
                                sort_keys=True,
                            )
                            + "\n"
                        )
                        handle["proc"].stdin.flush()
                        signaled = True
                except Exception:
                    signaled = False
            return {
                "execution_id": execution_id,
                "cancel_status": "already_requested",
                "signaled": signaled,
                "state": req.get("state"),
                "cancel_requested_at": req.get("cancel_requested_at"),
            }

        row = self.store._execution_get(execution_id)
        assert row is not None

        # Pre-claim: cancel reservation without spawning a child.
        if row["state"] == "spawn_reserved":
            ok = self.store._execution_transition(
                execution_id,
                {"spawn_reserved"},
                "cancelled",
                overall_result="cancelled",
                cancel_outcome="cancelled_before_spawn",
                cancelled_at=utc_now().isoformat(),
                process_status="cancelled",
                finalized_at=utc_now().isoformat(),
            )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return {
                "execution_id": execution_id,
                "cancel_status": "cancelled" if ok else "race_lost",
                "state": out["state"],
                "overall_result": out["overall_result"],
                "cancel_outcome": out.get("cancel_outcome"),
            }

        # Signal live supervisor (stdin CANCEL + spool marker).
        signaled = False
        with self._live_lock:
            handle = self._live.get(execution_id)
        if handle:
            spool: Path = handle["spool"]
            try:
                (spool / "cancel.request").write_text(
                    utc_now().isoformat(), encoding="utf-8"
                )
            except OSError:
                pass
            proc = handle["proc"]
            token = handle["run_token"]
            if proc.stdin is not None:
                try:
                    proc.stdin.write(
                        json.dumps(
                            {
                                "type": "CANCEL",
                                "run_token": token,
                                "execution_id": execution_id,
                            },
                            sort_keys=True,
                        )
                        + "\n"
                    )
                    proc.stdin.flush()
                    signaled = True
                except Exception:
                    signaled = False
        else:
            # Best-effort spool marker for supervisors not registered (recover path).
            spool = spool_dir(self.store.root, execution_id)
            try:
                spool.mkdir(parents=True, exist_ok=True)
                (spool / "cancel.request").write_text(
                    utc_now().isoformat(), encoding="utf-8"
                )
                signaled = True
            except OSError:
                signaled = False

        self.store._execution_update(
            execution_id,
            cancel_outcome="signal_sent" if signaled else "signal_unconfirmed",
        )
        self.store.audit(
            "execution_cancel_requested",
            "execution",
            execution_id,
            {"signaled": signaled, "state": row["state"]},
        )
        out = self.store._execution_get(execution_id)
        assert out is not None
        return {
            "execution_id": execution_id,
            "cancel_status": "requested",
            "signaled": signaled,
            "state": out["state"],
            "cancel_requested_at": out.get("cancel_requested_at"),
            "cancel_outcome": out.get("cancel_outcome"),
        }

    def cleanup_spools(self, *, now=None) -> list[dict[str, Any]]:
        """Enforce configured spool TTL for eligible finalized jobs."""
        return self.store._execution_cleanup_spools(
            ttl_days=self.config.spool_ttl_days, now=now
        )

    def recover(self, execution_id: str) -> dict[str, Any]:
        """Best-effort recovery without duplicate spawn after spawn_claimed."""
        row = self.store._execution_get(execution_id)
        if not row:
            raise ExecutionError("execution not found")
        if row["state"] in (
            "recorded_success",
            "completed_with_warnings",
            "failed",
            "refused",
            "indeterminate",
            "abandoned",
            "cancelled",
        ):
            return row

        if row["state"] == "spawn_reserved":
            # Prefer cancel outcome if operator already requested cancel.
            if row.get("cancel_requested_at"):
                self.store._execution_transition(
                    execution_id,
                    {"spawn_reserved"},
                    "cancelled",
                    overall_result="cancelled",
                    cancel_outcome="cancelled_before_spawn",
                    cancelled_at=utc_now().isoformat(),
                    process_status="cancelled",
                    finalized_at=utc_now().isoformat(),
                )
            else:
                self.store._execution_transition(
                    execution_id,
                    {"spawn_reserved"},
                    "abandoned",
                    overall_result="abandoned",
                    error_summary="recovered_unused_reservation",
                    finalized_at=utc_now().isoformat(),
                )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        spool = spool_dir(self.store.root, execution_id)
        result = read_json(spool / "result.json")
        if result and result.get("exit_code") is not None:
            intent = self._intent_from_row(row)
            return self._finalize_from_result(
                execution_id, intent, result, decision_spawn=row.get("decision_id_spawn")
            )

        sup = read_json(spool / "supervisor.json")
        if not sup:
            self.store._execution_transition(
                execution_id,
                {"spawn_claimed", "spawning", "running", "finalize_pending"},
                "indeterminate",
                overall_result="indeterminate",
                error_summary="missing_supervisor_spool_after_claim",
                process_status="indeterminate",
                finalized_at=utc_now().isoformat(),
            )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        pid = sup.get("pid")
        token = sup.get("run_token")
        start_id = sup.get("process_start_identity")
        if pid and token == row.get("supervisor_run_token") and pid_alive(int(pid)):
            live_start = process_start_identity(int(pid))
            if live_start and start_id and live_start == start_id:
                return row
            self.store._execution_transition(
                execution_id,
                {"spawn_claimed", "spawning", "running", "finalize_pending"},
                "indeterminate",
                overall_result="indeterminate",
                error_summary="pid_identity_mismatch_or_unavailable",
                finalized_at=utc_now().isoformat(),
            )
            out = self.store._execution_get(execution_id)
            assert out is not None
            return out

        self.store._execution_transition(
            execution_id,
            {"spawn_claimed", "spawning", "running", "finalize_pending"},
            "indeterminate",
            overall_result="indeterminate",
            error_summary="supervisor_exited_without_result",
            finalized_at=utc_now().isoformat(),
        )
        out = self.store._execution_get(execution_id)
        assert out is not None
        return out

    def _intent_from_row(self, row: dict[str, Any]) -> ExecutionIntent:
        from .intent import CaptureLimits, EvidenceRequirements

        target = json.loads(row["target_json"])
        caps = json.loads(row["capture_limits_json"])
        ev = json.loads(row["evidence_requirements_json"])
        return ExecutionIntent(
            engagement_id=row["engagement_id"],
            client_request_id=row["client_request_id"],
            tool_id=row["tool_id"],
            policy_method=row["policy_method"],
            target=TargetRef(
                **{k: target.get(k) for k in TargetRef.__dataclass_fields__}
            ),
            args=json.loads(row["args_canonical_json"]),
            http_method=row.get("http_method"),
            approval_id=row.get("approval_id"),
            timeout_seconds=int(row["timeout_seconds"]),
            capture=CaptureLimits(**caps),
            evidence=EvidenceRequirements(
                capture_stdout=ev.get("capture_stdout", True),
                capture_stderr=ev.get("capture_stderr", True),
                store_evidence=ev.get("store_evidence", False),
                artifact_globs=list(ev.get("artifact_globs") or []),
            ),
        )
