"""Typed MCP tool registry and strict input validation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..execution.redact import SecretArgumentError, assert_no_secrets
from .protocol import VALIDATION_ERROR, JsonRpcError

# Forbidden capability names — never register these.
FORBIDDEN_TOOL_NAMES = frozenset(
    {
        "run_command",
        "shell",
        "exec",
        "approve",
        "create_approval",
        "confirm_finding",
        "modify_scope",
        "rotate_key",
        "recover_key",
        "set_scope",
        "update_scope",
    }
)


@dataclass(frozen=True)
class McpToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool
    requires_authz: bool


def _obj_schema(
    properties: dict[str, Any],
    required: list[str],
    *,
    additional: bool = False,
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": additional,
    }


_TARGET_SCHEMA = _obj_schema(
    {
        "hostname": {"type": ["string", "null"]},
        "ip": {"type": ["string", "null"]},
        "url": {"type": ["string", "null"]},
        "protocol": {"type": ["string", "null"]},
        "port": {"type": ["integer", "null"]},
        "transport": {"type": "string", "enum": ["http", "non_http"]},
    },
    [],
    additional=False,
)

TOOL_SPECS: dict[str, McpToolSpec] = {
    "scope_check_preview": McpToolSpec(
        name="scope_check_preview",
        description=(
            "Non-authorizing deterministic scope preview against the active "
            "engagement config. Does NOT grant execution rights (authorizing=false)."
        ),
        input_schema=_obj_schema(
            {
                "engagement_id": {"type": "string", "minLength": 1},
                "target": _TARGET_SCHEMA,
                "policy_method": {"type": "string", "minLength": 1},
                "http_method": {"type": ["string", "null"]},
            },
            ["engagement_id", "target", "policy_method"],
        ),
        read_only=True,
        requires_authz=False,
    ),
    "nmap_scan_submit": McpToolSpec(
        name="nmap_scan_submit",
        description=(
            "Submit a typed Nmap ExecutionIntent via ExecutionRouter (local) "
            "or KaliExecutionCoordinator (kali). Authorization, approvals, and "
            "rate limits remain owner-enforced. Never bypasses scope gates."
        ),
        input_schema=_obj_schema(
            {
                "engagement_id": {"type": "string", "minLength": 1},
                "client_request_id": {"type": "string", "minLength": 1},
                "policy_method": {"type": "string", "minLength": 1},
                "target": _TARGET_SCHEMA,
                # Typed fields validated by NmapHostAdapter / nmap_schema after submit.
                "nmap_args": {"type": "object", "additionalProperties": True},
                "approval_id": {"type": ["string", "null"]},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400},
                "execution_target": {
                    "type": "string",
                    "enum": ["local", "kali"],
                },
            },
            [
                "engagement_id",
                "client_request_id",
                "policy_method",
                "target",
                "nmap_args",
            ],
        ),
        read_only=False,
        requires_authz=True,
    ),
    "execution_status": McpToolSpec(
        name="execution_status",
        description="Fetch sanitized execution job status (never leaks supervisor_run_token).",
        input_schema=_obj_schema(
            {"execution_id": {"type": "string", "minLength": 1}},
            ["execution_id"],
        ),
        read_only=True,
        requires_authz=False,
    ),
    "execution_cancel": McpToolSpec(
        name="execution_cancel",
        description="Request cancellation of an active execution via ExecutionRouter.cancel().",
        input_schema=_obj_schema(
            {"execution_id": {"type": "string", "minLength": 1}},
            ["execution_id"],
        ),
        read_only=False,
        requires_authz=True,
    ),
    "nmap_results_ingest": McpToolSpec(
        name="nmap_results_ingest",
        description=(
            "Ingest confined work/nmap.xml for an execution_id via ResultsEngine. "
            "Arbitrary filesystem paths are rejected."
        ),
        input_schema=_obj_schema(
            {
                "execution_id": {"type": "string", "minLength": 1},
                "engagement_id": {"type": "string"},
            },
            ["execution_id"],
        ),
        read_only=False,
        requires_authz=True,
    ),
    "findings_list": McpToolSpec(
        name="findings_list",
        description="List stored findings (optional status filter). Read-only.",
        input_schema=_obj_schema(
            {
                "status": {
                    "type": ["string", "null"],
                    "enum": [
                        None,
                        "observed",
                        "suspected",
                        "validated",
                        "confirmed",
                        "rejected",
                        "duplicate",
                    ],
                },
            },
            [],
        ),
        read_only=True,
        requires_authz=False,
    ),
    "report_generate": McpToolSpec(
        name="report_generate",
        description=(
            "Generate JSON or Markdown report from confined nmap.xml + findings "
            "for an execution_id."
        ),
        input_schema=_obj_schema(
            {
                "execution_id": {"type": "string", "minLength": 1},
                "format": {"type": "string", "enum": ["json", "markdown"]},
            },
            ["execution_id", "format"],
        ),
        read_only=True,
        requires_authz=False,
    ),
}


def list_tool_names() -> list[str]:
    return sorted(TOOL_SPECS.keys())


def tools_list_payload() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name in list_tool_names():
        spec = TOOL_SPECS[name]
        out.append(
            {
                "name": spec.name,
                "description": spec.description,
                "inputSchema": spec.input_schema,
                "annotations": {
                    "readOnlyHint": spec.read_only,
                    "destructiveHint": not spec.read_only,
                    "requiresAuthz": spec.requires_authz,
                },
            }
        )
    return out


def _type_ok(expected: Any, value: Any) -> bool:
    if isinstance(expected, list):
        return any(_type_ok(t, value) for t in expected)
    if expected == "null":
        return value is None
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return True


def _validate_against_schema(
    schema: dict[str, Any],
    value: Any,
    *,
    path: str,
) -> None:
    t = schema.get("type")
    if t is not None and not _type_ok(t, value):
        raise JsonRpcError(
            VALIDATION_ERROR,
            f"invalid type at {path}: expected {t}",
            data={"path": path},
        )
    if "enum" in schema:
        # Allow None in enum when present
        if value not in schema["enum"]:
            raise JsonRpcError(
                VALIDATION_ERROR,
                f"invalid enum value at {path}",
                data={"path": path},
            )
    if schema.get("type") == "string" or (
        isinstance(schema.get("type"), list) and "string" in schema["type"]
    ):
        if isinstance(value, str):
            if "minLength" in schema and len(value) < int(schema["minLength"]):
                raise JsonRpcError(
                    VALIDATION_ERROR,
                    f"string too short at {path}",
                    data={"path": path},
                )
    if schema.get("type") == "integer" or (
        isinstance(schema.get("type"), list) and "integer" in schema["type"]
    ):
        if isinstance(value, int) and not isinstance(value, bool):
            if "minimum" in schema and value < int(schema["minimum"]):
                raise JsonRpcError(
                    VALIDATION_ERROR,
                    f"integer below minimum at {path}",
                    data={"path": path},
                )
            if "maximum" in schema and value > int(schema["maximum"]):
                raise JsonRpcError(
                    VALIDATION_ERROR,
                    f"integer above maximum at {path}",
                    data={"path": path},
                )
    if isinstance(value, dict) and (
        schema.get("type") == "object"
        or (isinstance(schema.get("type"), list) and "object" in schema["type"])
    ):
        props = schema.get("properties") or {}
        additional = bool(schema.get("additionalProperties", False))
        required = list(schema.get("required") or [])
        for req in required:
            if req not in value:
                raise JsonRpcError(
                    VALIDATION_ERROR,
                    f"missing required field {path}.{req}",
                    data={"path": f"{path}.{req}"},
                )
        for k in value.keys():
            if k not in props and not additional:
                raise JsonRpcError(
                    VALIDATION_ERROR,
                    f"unknown field {path}.{k}",
                    data={"path": f"{path}.{k}"},
                )
        for k, v in value.items():
            if k in props:
                _validate_against_schema(props[k], v, path=f"{path}.{k}")


def validate_tool_arguments(tool_name: str, arguments: Any) -> dict[str, Any]:
    if tool_name in FORBIDDEN_TOOL_NAMES:
        raise JsonRpcError(VALIDATION_ERROR, f"forbidden tool: {tool_name}")
    if tool_name not in TOOL_SPECS:
        raise JsonRpcError(VALIDATION_ERROR, f"unknown tool: {tool_name}")
    if not isinstance(arguments, dict):
        raise JsonRpcError(VALIDATION_ERROR, "tool arguments must be an object")
    try:
        assert_no_secrets(arguments, "arguments")
    except SecretArgumentError as exc:
        raise JsonRpcError(VALIDATION_ERROR, str(exc)) from exc
    spec = TOOL_SPECS[tool_name]
    _validate_against_schema(spec.input_schema, arguments, path="arguments")
    # nmap_args nested secret check already covered by assert_no_secrets recursion
    return dict(arguments)
