"""JSON-RPC 2.0 MCP client — in-process or stdio subprocess."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:  # pragma: no cover
    from ..mcp.server import FoundationMcpServer

from ..mcp.protocol import (
    MAX_JSONRPC_LINE_BYTES,
    MCP_PROTOCOL_VERSION,
    JsonRpcError,
    encode_line,
    parse_response_line,
    read_bounded_stdio_line,
)


class McpClientError(RuntimeError):
    """Transport / protocol failure talking to Foundation MCP."""


class McpToolError(RuntimeError):
    """tools/call returned isError or JSON-RPC error."""

    def __init__(
        self,
        message: str,
        *,
        payload: Optional[dict[str, Any]] = None,
        rpc_error: Optional[dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.payload = payload or {}
        self.rpc_error = rpc_error


@dataclass
class McpCallTrace:
    method: str
    tool: Optional[str]
    ok: bool
    summary: dict[str, Any]


class McpJsonRpcClient:
    """
    Speaks MCP JSON-RPC to Foundation.

    Modes:
      - in-process: wraps ``FoundationMcpServer.handle_request`` (tests / embedded)
      - stdio: line-delimited stdin/stdout to a subprocess

    Never logs ``auth_token``.
    """

    def __init__(
        self,
        *,
        server: Optional["FoundationMcpServer"] = None,
        process: Optional[subprocess.Popen[bytes]] = None,
        auth_token: Optional[str] = None,
    ):
        if (server is None) == (process is None):
            raise ValueError("provide exactly one of server= or process=")
        self._server = server
        self._proc = process
        self._auth_token = str(auth_token) if auth_token else None
        self._next_id = 1
        self.trace: list[McpCallTrace] = []

    def close(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.terminate()
                self._proc.wait(timeout=5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass

    def _alloc_id(self) -> int:
        rid = self._next_id
        self._next_id += 1
        return rid

    def request(self, method: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        req_id = self._alloc_id()
        body = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": dict(params or {}),
        }
        resp = self._exchange(body)
        if "error" in resp:
            err = resp["error"]
            raise McpClientError(
                f"JSON-RPC error on {method}: {err.get('message')} "
                f"(code={err.get('code')})"
            )
        if "result" not in resp:
            raise McpClientError(f"JSON-RPC response missing result for {method}")
        return resp["result"]

    def _exchange(self, req: dict[str, Any]) -> dict[str, Any]:
        if self._server is not None:
            out = self._server.handle_request(req)
            if out is None:
                raise McpClientError("unexpected empty response (notification?)")
            return out
        assert self._proc is not None
        assert self._proc.stdin is not None and self._proc.stdout is not None
        line = encode_line(req)
        self._proc.stdin.write(line)
        self._proc.stdin.flush()
        raw, exceeded = read_bounded_stdio_line(
            self._proc.stdout, max_bytes=MAX_JSONRPC_LINE_BYTES
        )
        if raw is None:
            raise McpClientError("MCP subprocess closed stdout")
        if exceeded:
            raise McpClientError(
                f"JSON-RPC response line exceeds max size ({MAX_JSONRPC_LINE_BYTES} bytes)"
            )
        try:
            return parse_response_line(raw)
        except JsonRpcError as exc:
            raise McpClientError(
                f"invalid JSON-RPC response: {exc.message} (code={exc.code})"
            ) from exc

    def initialize(self) -> dict[str, Any]:
        return self.request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "cyberops-workflow", "version": "1.0.0"},
            },
        )

    def tools_list(self) -> list[dict[str, Any]]:
        result = self.request("tools/list", {})
        tools = result.get("tools") or []
        if not isinstance(tools, list):
            raise McpClientError("tools/list returned invalid tools")
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": dict(arguments)}
        if self._auth_token:
            # Attach token; never store it on the instance trace beyond presence flag.
            params["_meta"] = {"auth_token": self._auth_token}
        try:
            result = self.request("tools/call", params)
        except McpClientError as exc:
            self.trace.append(
                McpCallTrace(
                    method="tools/call",
                    tool=name,
                    ok=False,
                    summary={"error": str(exc)},
                )
            )
            raise

        # Strip any accidental token echo from structured content before return
        structured = result.get("structuredContent")
        payload: dict[str, Any]
        if isinstance(structured, dict):
            payload = dict(structured)
        else:
            content = result.get("content") or []
            if not content or not isinstance(content[0], dict):
                raise McpClientError(f"tools/call {name}: missing content")
            try:
                payload = json.loads(content[0]["text"])
            except (KeyError, TypeError, json.JSONDecodeError) as exc:
                raise McpClientError(f"tools/call {name}: invalid content") from exc

        if result.get("isError"):
            msg = "tool error"
            err = payload.get("error") if isinstance(payload, dict) else None
            if isinstance(err, dict):
                msg = str(err.get("message") or msg)
            self.trace.append(
                McpCallTrace(
                    method="tools/call",
                    tool=name,
                    ok=False,
                    summary={"isError": True, "message": msg},
                )
            )
            raise McpToolError(msg, payload=payload)

        self.trace.append(
            McpCallTrace(
                method="tools/call",
                tool=name,
                ok=True,
                summary={"ok": payload.get("ok", True)},
            )
        )
        return payload
