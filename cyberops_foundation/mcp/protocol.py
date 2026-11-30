"""JSON-RPC 2.0 / MCP message primitives with hard size limits."""

from __future__ import annotations

import json
from typing import Any, BinaryIO, Optional, Tuple

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_JSONRPC_LINE_BYTES = 1_048_576  # 1 MiB

# Standard JSON-RPC 2.0
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

# Application-level (MCP / CyberOps)
AUTH_REQUIRED = -32001
AUTHZ_DENIED = -32002
RATE_LIMITED = -32003
VALIDATION_ERROR = -32004
NOT_FOUND = -32005


class JsonRpcError(Exception):
    def __init__(
        self,
        code: int,
        message: str,
        *,
        data: Any = None,
        request_id: Any = None,
    ):
        super().__init__(message)
        self.code = int(code)
        self.message = str(message)
        self.data = data
        self.request_id = request_id

    def to_response(self, request_id: Any = None) -> dict[str, Any]:
        rid = self.request_id if request_id is None else request_id
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return {"jsonrpc": "2.0", "id": rid, "error": err}


def make_result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def make_error(
    request_id: Any,
    code: int,
    message: str,
    *,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": err}


def encode_line(obj: dict[str, Any]) -> bytes:
    raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return raw + b"\n"


def read_bounded_stdio_line(
    stream: BinaryIO,
    *,
    max_bytes: int = MAX_JSONRPC_LINE_BYTES,
) -> Tuple[Optional[bytes], bool]:
    """
    Read one stdio line with a hard byte cap (fail-closed against OOM).

    Returns ``(line, exceeded)``:
      - ``(None, False)`` on clean EOF with no buffered bytes
      - ``(bytes, False)`` for a normal line (includes trailing ``\\n`` when present)
      - ``(b"", True)`` when the line exceeded ``max_bytes`` — remaining bytes until
        ``\\n``/EOF are drained and discarded so the stream stays synchronized

    Cap check uses ``max_bytes + 1`` observation: as soon as ``len(buf) > max_bytes``,
    the line is treated as oversized.
    """
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")
    buf = bytearray()
    exceeded = False
    while True:
        chunk = stream.read(1)
        if not chunk:
            if not buf and not exceeded:
                return None, False
            if exceeded:
                return b"", True
            return bytes(buf), False
        if exceeded:
            if chunk == b"\n":
                return b"", True
            continue
        buf.extend(chunk)
        if chunk == b"\n":
            return bytes(buf), False
        if len(buf) > max_bytes:
            # Drop buffered content immediately — do not retain oversized payload.
            buf.clear()
            exceeded = True


def _decode_jsonrpc_object(raw_line: bytes | str) -> dict[str, Any]:
    """Shared size / UTF-8 / JSON-object decode for request and response lines."""
    if isinstance(raw_line, str):
        data = raw_line.encode("utf-8")
    else:
        data = raw_line
    # Strip trailing newline(s) for size check of payload body
    body = data.rstrip(b"\r\n")
    if len(body) > MAX_JSONRPC_LINE_BYTES:
        raise JsonRpcError(
            PARSE_ERROR,
            f"JSON-RPC line exceeds max size ({MAX_JSONRPC_LINE_BYTES} bytes)",
        )
    if not body.strip():
        raise JsonRpcError(PARSE_ERROR, "empty JSON-RPC line")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JsonRpcError(PARSE_ERROR, "JSON-RPC line is not valid UTF-8") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise JsonRpcError(PARSE_ERROR, f"Parse error: {exc}") from exc
    if not isinstance(obj, dict):
        raise JsonRpcError(INVALID_REQUEST, "JSON-RPC message must be an object")
    if obj.get("jsonrpc") != "2.0":
        raise JsonRpcError(
            INVALID_REQUEST, "jsonrpc must be '2.0'", request_id=obj.get("id")
        )
    return obj


def parse_line(raw_line: bytes | str) -> dict[str, Any]:
    """Parse one JSON-RPC *request* line. Enforces max size; raises JsonRpcError."""
    obj = _decode_jsonrpc_object(raw_line)
    if "method" not in obj or not isinstance(obj.get("method"), str) or not obj["method"]:
        raise JsonRpcError(INVALID_REQUEST, "method required", request_id=obj.get("id"))
    params = obj.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise JsonRpcError(
            INVALID_PARAMS,
            "params must be an object",
            request_id=obj.get("id"),
        )
    obj["params"] = params
    return obj


def parse_response_line(raw_line: bytes | str) -> dict[str, Any]:
    """
    Parse one JSON-RPC *response* line from a server.

    Validates size, UTF-8, JSON object, jsonrpc=2.0, and presence of result or error.
    Does NOT require ``method`` (unlike parse_line for requests).
    """
    obj = _decode_jsonrpc_object(raw_line)
    has_result = "result" in obj
    has_error = "error" in obj
    if not has_result and not has_error:
        raise JsonRpcError(
            INVALID_REQUEST,
            "JSON-RPC response requires result or error",
            request_id=obj.get("id"),
        )
    if has_error and not isinstance(obj.get("error"), dict):
        raise JsonRpcError(
            INVALID_REQUEST,
            "JSON-RPC error must be an object",
            request_id=obj.get("id"),
        )
    return obj


def tool_call_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    """MCP tools/call result envelope with structured JSON text content."""
    text = json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": bool(is_error),
        "structuredContent": payload if isinstance(payload, dict) else {"value": payload},
    }


def redact_secrets_in_obj(obj: Any) -> Any:
    """Shallow-safe redaction for audit/logging (never log tokens)."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_l = str(k).lower()
            if any(
                s in key_l
                for s in (
                    "auth_token",
                    "supervisor_run_token",
                    "password",
                    "secret",
                    "hmac",
                    "api_key",
                    "authorization",
                )
            ):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_secrets_in_obj(v)
        return out
    if isinstance(obj, list):
        return [redact_secrets_in_obj(x) for x in obj]
    return obj
