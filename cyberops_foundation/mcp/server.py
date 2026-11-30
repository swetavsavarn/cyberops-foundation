"""Governed Foundation MCP server (stdio JSON-RPC 2.0)."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Optional, TextIO

from ..execution.intent import CaptureLimits, EvidenceRequirements, ExecutionConfig, ExecutionIntent
from ..execution.kali.executor import KaliExecutionCoordinator, KaliGovernedResult
from ..execution.router import ExecutionError, ExecutionRouter
from ..execution.spool import SpoolPathError, resolve_confined_spool_dir
from ..results.ingestor import ResultsEngine
from ..results.nmap_xml_parser import parse_nmap_xml_file
from ..results.reporter import render_json_report, render_markdown_report
from ..schema import FindingStatus, utc_now
from ..scope_evaluator import evaluate
from ..scope_schema import EvaluateRequest, TargetRef
from ..store import FoundationStore
from .protocol import (
    AUTH_REQUIRED,
    AUTHZ_DENIED,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    MAX_JSONRPC_LINE_BYTES,
    METHOD_NOT_FOUND,
    MCP_PROTOCOL_VERSION,
    NOT_FOUND,
    RATE_LIMITED,
    VALIDATION_ERROR,
    JsonRpcError,
    encode_line,
    make_error,
    make_result,
    parse_line,
    read_bounded_stdio_line,
    redact_secrets_in_obj,
    tool_call_result,
)
from .schemas import TOOL_SPECS, tools_list_payload, validate_tool_arguments

_SANITIZE_DROP_KEYS = frozenset(
    {
        "supervisor_run_token",
        "auth_token",
        "hmac_key",
        "hmac_secret",
        "private_key",
    }
)


def _sanitize_execution_row(row: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if row is None:
        return None
    out: dict[str, Any] = {}
    for k, v in row.items():
        key_l = str(k).lower()
        if k in _SANITIZE_DROP_KEYS or (
            "token" in key_l and "client_request" not in key_l
        ):
            continue
        if k == "payload_json" and isinstance(v, str):
            try:
                parsed = json.loads(v)
                out[k] = redact_secrets_in_obj(parsed)
            except json.JSONDecodeError:
                out[k] = "[unparseable]"
            continue
        out[k] = v
    # Explicit guarantee
    out.pop("supervisor_run_token", None)
    return out


def _parse_target(raw: dict[str, Any]) -> TargetRef:
    return TargetRef(
        hostname=raw.get("hostname"),
        ip=raw.get("ip"),
        url=raw.get("url"),
        protocol=raw.get("protocol"),
        port=raw.get("port"),
        transport=str(raw.get("transport") or "non_http"),
    )


class FoundationMcpServer:
    """
    Owner-governed MCP server.

    Never bypasses scope, approvals, or rate limits. Never exposes shell tools.
    Optional shared-secret auth via constructor auth_token or CYBEROPS_MCP_AUTH_TOKEN.
    """

    def __init__(
        self,
        store: FoundationStore,
        router: ExecutionRouter,
        *,
        results_engine: Optional[ResultsEngine] = None,
        auth_token: Optional[str] = None,
        kali_coordinator: Optional[KaliExecutionCoordinator] = None,
    ):
        self.store = store
        self.router = router
        self.results_engine = results_engine or ResultsEngine()
        self.kali_coordinator = kali_coordinator
        env_tok = os.environ.get("CYBEROPS_MCP_AUTH_TOKEN")
        configured = auth_token if auth_token is not None else env_tok
        self._auth_token = str(configured) if configured else None
        self._initialized = False

    # --- Transport ---

    def serve_stdio(
        self,
        stdin: BinaryIO | TextIO | None = None,
        stdout: BinaryIO | TextIO | None = None,
    ) -> None:
        """Line-delimited JSON-RPC loop. stdout is protocol-only."""
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer
        # Prefer binary buffers when wrapping text streams
        if hasattr(in_stream, "buffer"):
            in_stream = in_stream.buffer  # type: ignore[assignment]
        if hasattr(out_stream, "buffer"):
            out_stream = out_stream.buffer  # type: ignore[assignment]

        while True:
            line, exceeded = read_bounded_stdio_line(
                in_stream, max_bytes=MAX_JSONRPC_LINE_BYTES
            )
            if line is None:
                break
            if exceeded:
                # Fail closed: refuse oversized line, keep loop healthy, no OOM.
                response = make_error(
                    None,
                    INVALID_REQUEST,
                    f"JSON-RPC line exceeds max size ({MAX_JSONRPC_LINE_BYTES} bytes)",
                )
                out_stream.write(encode_line(response))
                out_stream.flush()
                continue
            response = self.handle_raw_line(line)
            if response is None:
                continue  # notification
            out_stream.write(encode_line(response))
            out_stream.flush()

    def handle_raw_line(self, raw_line: bytes | str) -> Optional[dict[str, Any]]:
        try:
            req = parse_line(raw_line)
        except JsonRpcError as exc:
            return exc.to_response(exc.request_id)
        except Exception as exc:  # noqa: BLE001
            return make_error(None, INTERNAL_ERROR, "internal parse failure")
        return self.handle_request(req)

    def handle_request(self, req: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = req["method"]
        params = req.get("params") or {}
        req_id = req.get("id")
        is_notification = "id" not in req

        try:
            result = self._dispatch(method, params, req_id=req_id)
        except JsonRpcError as exc:
            if is_notification:
                return None
            return exc.to_response(req_id if exc.request_id is None else exc.request_id)
        except ExecutionError as exc:
            if is_notification:
                return None
            msg = str(exc)
            code = AUTHZ_DENIED if "scope" in msg.lower() or "denied" in msg.lower() else VALIDATION_ERROR
            if "rate" in msg.lower():
                code = RATE_LIMITED
            return make_error(req_id, code, msg)
        except Exception as exc:  # noqa: BLE001
            if is_notification:
                return None
            # Never leak stack traces / secrets
            return make_error(req_id, INTERNAL_ERROR, "internal error")

        if is_notification:
            return None
        return make_result(req_id, result)

    def _dispatch(self, method: str, params: dict[str, Any], *, req_id: Any) -> Any:
        if method == "initialize":
            self._initialized = True
            return {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "cyberops-foundation-mcp",
                    "version": "1.0.0",
                },
            }
        if method == "notifications/initialized":
            self._initialized = True
            return None
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": tools_list_payload()}
        if method == "tools/call":
            return self._tools_call(params, req_id=req_id)
        raise JsonRpcError(METHOD_NOT_FOUND, f"Method not found: {method}", request_id=req_id)

    def _extract_and_strip_auth(self, params: dict[str, Any]) -> tuple[dict[str, Any], Optional[str]]:
        meta = params.get("_meta")
        token = None
        if isinstance(meta, dict):
            token = meta.get("auth_token")
            # Work on a shallow copy so we never mutate caller unexpectedly
            params = dict(params)
            meta_copy = dict(meta)
            meta_copy.pop("auth_token", None)
            if meta_copy:
                params["_meta"] = meta_copy
            else:
                params.pop("_meta", None)
        return params, str(token) if token is not None else None

    def _require_auth(self, presented: Optional[str]) -> None:
        if not self._auth_token:
            return
        if not presented or not hmac.compare_digest(str(presented), self._auth_token):
            raise JsonRpcError(AUTH_REQUIRED, "MCP authentication failed")

    def _tools_call(self, params: dict[str, Any], *, req_id: Any) -> dict[str, Any]:
        params, presented = self._extract_and_strip_auth(params)
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not name:
            self._audit_denied("unknown", "missing tool name")
            raise JsonRpcError(INVALID_PARAMS, "tools/call requires name", request_id=req_id)
        if not isinstance(arguments, dict):
            self._audit_denied(name, "arguments must be object")
            raise JsonRpcError(INVALID_PARAMS, "arguments must be an object", request_id=req_id)

        try:
            self._require_auth(presented)
        except JsonRpcError as exc:
            self._audit_denied(name, "auth_failed")
            raise

        if name not in TOOL_SPECS:
            self._audit_denied(name, "unknown_tool")
            raise JsonRpcError(METHOD_NOT_FOUND, f"unknown tool: {name}", request_id=req_id)

        try:
            args = validate_tool_arguments(name, arguments)
        except JsonRpcError as exc:
            self._audit_denied(name, f"validation:{exc.message}")
            raise

        try:
            payload = self._invoke_tool(name, args)
            self._audit_called(name, "ok", req_id=req_id)
            return tool_call_result(payload, is_error=False)
        except JsonRpcError as exc:
            self._audit_denied(name, exc.message)
            # Return as tools/call error envelope when it's a tool-level failure
            if exc.code in (AUTHZ_DENIED, RATE_LIMITED, NOT_FOUND, VALIDATION_ERROR):
                return tool_call_result(
                    {"ok": False, "error": {"code": exc.code, "message": exc.message, "data": exc.data}},
                    is_error=True,
                )
            raise
        except ExecutionError as exc:
            msg = str(exc)
            self._audit_denied(name, msg)
            return tool_call_result(
                {"ok": False, "error": {"message": msg}},
                is_error=True,
            )
        except (ValueError, SpoolPathError, FileNotFoundError) as exc:
            self._audit_denied(name, str(exc))
            return tool_call_result(
                {"ok": False, "error": {"message": str(exc)}},
                is_error=True,
            )

    def _audit_called(self, tool: str, outcome: str, *, req_id: Any) -> None:
        self.store.audit(
            "mcp_tool_called",
            "mcp",
            str(tool),
            redact_secrets_in_obj(
                {
                    "tool": tool,
                    "request_id": req_id,
                    "caller_type": "mcp_agent",
                    "outcome": outcome,
                }
            ),
        )

    def _audit_denied(self, tool: str, reason: str) -> None:
        self.store.audit(
            "mcp_tool_denied",
            "mcp",
            str(tool or "unknown"),
            redact_secrets_in_obj(
                {
                    "tool": tool,
                    "caller_type": "mcp_agent",
                    "reason": reason,
                }
            ),
        )

    # --- Tools ---

    def _invoke_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "scope_check_preview":
            return self._tool_scope_check_preview(args)
        if name == "nmap_scan_submit":
            return self._tool_nmap_scan_submit(args)
        if name == "execution_status":
            return self._tool_execution_status(args)
        if name == "execution_cancel":
            return self._tool_execution_cancel(args)
        if name == "nmap_results_ingest":
            return self._tool_nmap_results_ingest(args)
        if name == "findings_list":
            return self._tool_findings_list(args)
        if name == "report_generate":
            return self._tool_report_generate(args)
        raise JsonRpcError(METHOD_NOT_FOUND, f"unknown tool: {name}")

    def _tool_scope_check_preview(self, args: dict[str, Any]) -> dict[str, Any]:
        engagement_id = str(args["engagement_id"])
        config = self.store.get_active_scope_config(engagement_id)
        if config is None:
            raise JsonRpcError(NOT_FOUND, "no active scope config for engagement")
        target = _parse_target(dict(args["target"]))
        http_method = args.get("http_method")
        req = EvaluateRequest(
            target=target,
            policy_method=str(args["policy_method"]),
            http_method=str(http_method) if http_method else None,
            action={},
            evaluation_time=datetime.now(timezone.utc),
        )
        decision = evaluate(config, req)
        return {
            "ok": True,
            "authorizing": False,
            "note": "Preview only — does not authorize execution",
            "decision": decision.deterministic_dict(),
        }

    def _tool_nmap_scan_submit(self, args: dict[str, Any]) -> dict[str, Any]:
        target = _parse_target(dict(args["target"]))
        nmap_args = dict(args.get("nmap_args") or {})
        timeout = int(args.get("timeout_seconds") or 60)
        execution_target = str(args.get("execution_target") or "local")
        if execution_target not in ("local", "kali"):
            raise JsonRpcError(VALIDATION_ERROR, "execution_target must be local or kali")

        if execution_target == "kali":
            return self._tool_nmap_scan_submit_kali(
                args, target=target, nmap_args=nmap_args, timeout=timeout
            )

        intent = ExecutionIntent(
            engagement_id=str(args["engagement_id"]),
            client_request_id=str(args["client_request_id"]),
            tool_id="nmap",
            policy_method=str(args["policy_method"]),
            target=target,
            args=nmap_args,
            approval_id=args.get("approval_id"),
            timeout_seconds=timeout,
            capture=CaptureLimits(),
            evidence=EvidenceRequirements(store_evidence=False),
        )
        result = self.router.submit(intent)
        sanitized = _sanitize_execution_row(dict(result))
        assert sanitized is not None
        sanitized["execution_target"] = "local"
        return {"ok": True, "execution": sanitized}

    def _tool_nmap_scan_submit_kali(
        self,
        args: dict[str, Any],
        *,
        target: TargetRef,
        nmap_args: dict[str, Any],
        timeout: int,
    ) -> dict[str, Any]:
        if self.kali_coordinator is None:
            raise JsonRpcError(
                VALIDATION_ERROR,
                "kali execution target not configured",
            )
        intent = ExecutionIntent(
            engagement_id=str(args["engagement_id"]),
            client_request_id=str(args["client_request_id"]),
            tool_id="nmap_kali",
            policy_method=str(args["policy_method"]),
            target=target,
            args=nmap_args,
            approval_id=args.get("approval_id"),
            timeout_seconds=timeout,
            capture=CaptureLimits(),
            evidence=EvidenceRequirements(store_evidence=False),
        )
        governed: KaliGovernedResult = self.kali_coordinator.submit(intent)
        envelope = {
            "execution_id": governed.execution_id,
            "overall_result": governed.overall_result,
            "refusal_reason": governed.refusal_reason,
            "decision_id": governed.decision_id,
            "execution_target": "kali",
            "state": governed.overall_result,
        }
        if governed.transport is not None:
            envelope["timed_out"] = governed.transport.timed_out
            envelope["xml_fetched"] = governed.transport.xml_fetched
        return {"ok": True, "execution": redact_secrets_in_obj(envelope)}

    def _tool_execution_status(self, args: dict[str, Any]) -> dict[str, Any]:
        eid = str(args["execution_id"])
        row = self.store._execution_get(eid)
        if row is None:
            raise JsonRpcError(NOT_FOUND, "execution not found")
        sanitized = _sanitize_execution_row(row)
        assert sanitized is not None
        if "supervisor_run_token" in sanitized:
            raise RuntimeError("sanitize failed: supervisor_run_token leaked")
        return {"ok": True, "execution": sanitized}

    def _tool_execution_cancel(self, args: dict[str, Any]) -> dict[str, Any]:
        eid = str(args["execution_id"])
        row = self.store._execution_get(eid)
        if row is not None:
            result = self.router.cancel(eid)
            return {
                "ok": True,
                "execution_target": "local",
                "cancel": _sanitize_execution_row(dict(result)) or result,
            }
        if self.kali_coordinator is not None:
            result = self.kali_coordinator.cancel(eid)
            return {
                "ok": True,
                "execution_target": "kali",
                "cancel": redact_secrets_in_obj(dict(result)),
            }
        raise JsonRpcError(NOT_FOUND, "execution not found")

    def _resolve_nmap_xml(self, execution_id: str) -> Path:
        """
        Resolve confined spool work/nmap.xml for local router jobs or Kali jobs.

        Local jobs have an execution_jobs row with spool_path_rel.
        Kali coordinator jobs write the same confined path without a job row —
        confinement still requires exact ``spool/execution/<execution_id>``.
        """
        row = self.store._execution_get(execution_id)
        spool_rel = row.get("spool_path_rel") if row else None
        try:
            spool = resolve_confined_spool_dir(
                self.store.root, execution_id, spool_rel
            )
        except SpoolPathError:
            if row is None:
                raise JsonRpcError(NOT_FOUND, "execution not found") from None
            raise
        xml_path = spool / "work" / "nmap.xml"
        # Confinement: path must remain under spool/work
        xml_real = Path(os.path.realpath(xml_path))
        work_real = Path(os.path.realpath(spool / "work"))
        if work_real not in xml_real.parents and xml_real != work_real / "nmap.xml":
            # Also allow exact file under work
            if xml_real.parent != work_real:
                raise SpoolPathError("nmap.xml escapes confined work directory")
        if not xml_path.is_file():
            raise FileNotFoundError(f"nmap.xml not found for execution {execution_id}")
        return xml_path

    def _tool_nmap_results_ingest(self, args: dict[str, Any]) -> dict[str, Any]:
        eid = str(args["execution_id"])
        engagement_id = str(args.get("engagement_id") or "")
        xml_path = self._resolve_nmap_xml(eid)
        ingested = self.results_engine.ingest_nmap_xml(
            self.store,
            execution_id=eid,
            xml_path=xml_path,
            engagement_id=engagement_id,
        )
        return {
            "ok": True,
            "raw_evidence_id": ingested.evidence_meta.evidence_id,
            "sha256": ingested.evidence_meta.sha256,
            "hosts_count": len(ingested.scan_result.hosts),
            "findings_count": len(ingested.findings),
            "deduplicated_count": ingested.deduplicated_count,
            "skipped_closed_count": ingested.skipped_closed_count,
            "incomplete_scan": ingested.scan_result.incomplete_scan,
            "warnings": list(ingested.scan_result.warnings),
        }

    def _tool_findings_list(self, args: dict[str, Any]) -> dict[str, Any]:
        status_raw = args.get("status")
        status = FindingStatus(status_raw) if status_raw else None
        findings = self.store.list_findings(status=status)
        return {
            "ok": True,
            "count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    def _tool_report_generate(self, args: dict[str, Any]) -> dict[str, Any]:
        eid = str(args["execution_id"])
        fmt = str(args["format"])
        xml_path = self._resolve_nmap_xml(eid)
        scan = parse_nmap_xml_file(xml_path, execution_id=eid)
        findings = [
            f
            for f in self.store.list_findings()
            if f.source_run_id == eid and f.status != FindingStatus.DUPLICATE
        ]
        if fmt == "json":
            report = render_json_report(scan, findings)
        else:
            report = render_markdown_report(scan, findings)
        return {
            "ok": True,
            "format": fmt,
            "execution_id": eid,
            "incomplete_scan": scan.incomplete_scan,
            "report": report,
        }


def _load_exec_config(path: Path) -> tuple[ExecutionConfig, Optional[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config-json must be an object")
    auth = data.pop("auth_token", None)
    cfg = ExecutionConfig(**data)
    return cfg, str(auth) if auth else None


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="CyberOps Foundation MCP server (stdio)")
    parser.add_argument("--store-root", required=True, help="FoundationStore root directory")
    parser.add_argument(
        "--config-json",
        required=True,
        help="ExecutionConfig JSON (python_executable, tool_executables, trusted_*)",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Optional MCP shared secret (else CYBEROPS_MCP_AUTH_TOKEN / config auth_token)",
    )
    args = parser.parse_args(argv)

    store = FoundationStore(Path(args.store_root))
    # Keys must already exist for production; initialize only if empty catalog allowed
    try:
        store.initialize_keys()
    except Exception:
        # Store may already have keys — continue if open
        pass
    cfg, cfg_auth = _load_exec_config(Path(args.config_json))
    router = ExecutionRouter(store, cfg)
    auth = args.auth_token or cfg_auth
    server = FoundationMcpServer(store, router, auth_token=auth)
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
