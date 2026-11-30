"""S1-D Governed MCP server tests (no live network scans / no HexStrike)."""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from cyberops_foundation.execution.intent import ExecutionConfig
from cyberops_foundation.execution.router import ExecutionRouter
from cyberops_foundation.execution.trust import validate_trusted_owner_writable_prefixes
from cyberops_foundation.mcp.protocol import (
    AUTH_REQUIRED,
    MAX_JSONRPC_LINE_BYTES,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    MCP_PROTOCOL_VERSION,
)
from cyberops_foundation.mcp.schemas import FORBIDDEN_TOOL_NAMES, TOOL_SPECS, list_tool_names
from cyberops_foundation.mcp.server import FoundationMcpServer
from cyberops_foundation.schema import FindingStatus
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.store import FoundationStore


def _scope(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_s1d",
        "config_version": 1,
        "name": "s1d-mcp",
        "targets": {
            "domains": ["localhost"],
            "ipv4": ["127.0.0.0/8", "10.0.0.0/8"],
            "ipv6": ["::1/128"],
            "urls": [],
        },
        "exclusions": {"domains": [], "ipv4": [], "ipv6": [], "paths": []},
        "endpoints": [],
        "methods": {
            "passive_recon": "allow",
            "active_web_scanning": "allow",
            "exploitation": "deny",
        },
        "rate_limits": {},
        "time_windows": [],
        "approval_requirements": {"required_for": []},
    }
    base.update(over)
    return base


def _trusted_for(tmp: Path, python: Path) -> list[str]:
    real_tmp = Path(os.path.realpath(tmp))
    real_py = Path(os.path.realpath(python))
    trusted = [
        str(real_tmp) + "/",
        str(tmp) + "/",
        str(python.parent) + "/",
        str(real_py.parent) + "/",
        "/opt/homebrew/",
        "/usr/local/",
        "/private/var/folders/",
        "/var/folders/",
        "/Users/swetavsavarn/hexstrike-ai/",
    ]
    for parent in real_py.parents:
        trusted.append(str(parent) + "/")
        if parent.name in ("Cellar", "Frameworks", "hexstrike-ai", "Users"):
            break
    return validate_trusted_owner_writable_prefixes(trusted)


class McpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1d-mcp-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        cfg = load_scope_dict(_scope())
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)

        stub = self.tmp / "nmap-stub"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "argv = sys.argv[1:]\n"
            "if '-oX' in argv:\n"
            "    i = argv.index('-oX')\n"
            "    out = argv[i+1]\n"
            "    if out != '-':\n"
            "        Path(out).write_text(\n"
            "            '<?xml version=\"1.0\"?>'\n"
            "            '<nmaprun scanner=\"nmap\" args=\"stub\" start=\"1\" startstr=\"t\" '\n"
            "            'version=\"7.94\" xmloutputversion=\"1.05\">'\n"
            "            '<host><status state=\"up\" reason=\"echo\"/>'\n"
            "            '<address addr=\"127.0.0.1\" addrtype=\"ipv4\"/>'\n"
            "            '<ports><port protocol=\"tcp\" portid=\"80\">'\n"
            "            '<state state=\"open\" reason=\"syn-ack\"/>'\n"
            "            '<service name=\"http\" conf=\"10\"/>'\n"
            "            '</port></ports></host>'\n"
            "            '<runstats><finished time=\"2\" timestr=\"t\" summary=\"ok\" exit=\"success\"/>'\n"
            "            '<hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>',\n"
            "            encoding='utf-8',\n"
            "        )\n"
            "print('STUB_OK', ' '.join(argv))\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        python = Path(sys.executable)
        if not python.is_absolute():
            python = python.resolve()
        self.exec_cfg = ExecutionConfig(
            python_executable=str(python),
            tool_executables={"nmap": str(Path(os.path.realpath(stub)))},
            trusted_python_paths=[str(python)],
            trusted_owner_writable_prefixes=_trusted_for(self.tmp, python),
        )
        self.router = ExecutionRouter(self.store, self.exec_cfg)
        self.auth = "test-mcp-token-please-keep-secret"
        self.server = FoundationMcpServer(
            self.store, self.router, auth_token=self.auth
        )

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _rpc(self, method: str, params: dict | None = None, *, req_id=1, auth: str | None = "ok"):
        p = dict(params or {})
        if auth == "ok":
            p["_meta"] = {"auth_token": self.auth}
        elif auth is not None:
            p["_meta"] = {"auth_token": auth}
        req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": p}
        return self.server.handle_request(req)

    def _tool(self, name: str, arguments: dict, *, auth: str | None = "ok", req_id=1):
        return self._rpc(
            "tools/call",
            {"name": name, "arguments": arguments},
            req_id=req_id,
            auth=auth,
        )

    def _tool_payload(self, resp: dict) -> dict:
        self.assertIn("result", resp)
        result = resp["result"]
        text = result["content"][0]["text"]
        return json.loads(text)

    def _audit_types(self) -> list[str]:
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT event_type FROM audit_events ORDER BY ts ASC, rowid ASC"
            ).fetchall()
        return [str(r[0]) for r in rows]


class LifecycleTests(McpCase):
    def test_initialize_list_ping_unknown_malformed_oversized(self):
        init = self.server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
            }
        )
        self.assertEqual(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertEqual(init["result"]["serverInfo"]["name"], "cyberops-foundation-mcp")

        listed = self._rpc("tools/list", {})
        names = {t["name"] for t in listed["result"]["tools"]}
        self.assertEqual(names, set(list_tool_names()))
        for bad in FORBIDDEN_TOOL_NAMES:
            self.assertNotIn(bad, names)

        ping = self._rpc("ping", {})
        self.assertEqual(ping["result"], {})

        unknown = self._rpc("no/such/method", {})
        self.assertEqual(unknown["error"]["code"], METHOD_NOT_FOUND)

        malformed = self.server.handle_raw_line(b"{not-json")
        self.assertEqual(malformed["error"]["code"], PARSE_ERROR)

        huge = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"' + (b"a" * (MAX_JSONRPC_LINE_BYTES + 10)) + b'"}}'
        over = self.server.handle_raw_line(huge)
        self.assertEqual(over["error"]["code"], PARSE_ERROR)


class AuthAndValidationTests(McpCase):
    def test_auth_token_enforcement_and_no_leak(self):
        missing = self._tool(
            "findings_list",
            {},
            auth=None,
        )
        self.assertEqual(missing["error"]["code"], AUTH_REQUIRED)
        blob = json.dumps(missing)
        self.assertNotIn(self.auth, blob)

        wrong = self._tool("findings_list", {}, auth="wrong-token")
        self.assertEqual(wrong["error"]["code"], AUTH_REQUIRED)

        ok = self._tool("findings_list", {})
        self.assertIn("result", ok)
        self.assertNotIn(self.auth, json.dumps(ok))

        # Audit must not contain the raw token
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT details_json FROM audit_events WHERE event_type LIKE 'mcp_%'"
            ).fetchall()
        for r in rows:
            self.assertNotIn(self.auth, r[0])

    def test_schema_validation_unknown_tool_extra_args_secrets(self):
        unknown = self._tool("run_command", {"cmd": "id"})
        # unknown tool -> method not found at tools/call level
        self.assertTrue(
            unknown.get("error", {}).get("code") == METHOD_NOT_FOUND
            or unknown.get("result", {}).get("isError")
        )

        extra = self._tool(
            "execution_status",
            {"execution_id": "x", "evil": True},
        )
        self.assertTrue(extra.get("result", {}).get("isError") or "error" in extra)

        secrets = self._tool(
            "nmap_scan_submit",
            {
                "engagement_id": "eng_s1d",
                "client_request_id": "sec-1",
                "policy_method": "passive_recon",
                "target": {"ip": "127.0.0.1", "transport": "non_http"},
                "nmap_args": {"scan_type": "-sn", "password": "nope"},
            },
        )
        self.assertTrue(secrets.get("result", {}).get("isError") or "error" in secrets)


class AuthzBypassTests(McpCase):
    def test_out_of_scope_refused(self):
        resp = self._tool(
            "nmap_scan_submit",
            {
                "engagement_id": "eng_s1d",
                "client_request_id": "oos-1",
                "policy_method": "passive_recon",
                "target": {"ip": "8.8.8.8", "transport": "non_http"},
                "nmap_args": {"scan_type": "-sn"},
            },
        )
        payload = self._tool_payload(resp)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["execution"]["overall_result"], "refused")

    def test_passive_recon_active_scan_rejected(self):
        resp = self._tool(
            "nmap_scan_submit",
            {
                "engagement_id": "eng_s1d",
                "client_request_id": "smuggle-1",
                "policy_method": "passive_recon",
                "target": {"ip": "127.0.0.1", "transport": "non_http"},
                "nmap_args": {
                    "scan_type": "-sT",
                    "ports": "80",
                    "skip_discovery": True,
                },
            },
        )
        # Adapter smuggling guard -> error / isError
        if "result" in resp:
            self.assertTrue(resp["result"]["isError"])
        else:
            self.assertIn("error", resp)

    def test_exploitation_denied_by_scope(self):
        resp = self._tool(
            "nmap_scan_submit",
            {
                "engagement_id": "eng_s1d",
                "client_request_id": "exploit-1",
                "policy_method": "exploitation",
                "target": {"ip": "127.0.0.1", "transport": "non_http"},
                "nmap_args": {"scan_type": "-sn"},
            },
        )
        payload = self._tool_payload(resp)
        self.assertEqual(payload["execution"]["overall_result"], "refused")

    def test_no_privileged_admin_tools(self):
        for name in (
            "approve",
            "create_approval",
            "confirm_finding",
            "modify_scope",
            "run_command",
            "shell",
        ):
            self.assertNotIn(name, TOOL_SPECS)


class EndToEndGovernedFlow(McpCase):
    def test_preview_submit_status_ingest_findings_report_cancel_audit(self):
        preview = self._tool_payload(
            self._tool(
                "scope_check_preview",
                {
                    "engagement_id": "eng_s1d",
                    "target": {"ip": "127.0.0.1", "transport": "non_http"},
                    "policy_method": "active_web_scanning",
                },
            )
        )
        self.assertFalse(preview["authorizing"])
        self.assertIn("decision", preview)

        submitted = self._tool_payload(
            self._tool(
                "nmap_scan_submit",
                {
                    "engagement_id": "eng_s1d",
                    "client_request_id": "e2e-1",
                    "policy_method": "active_web_scanning",
                    "target": {"ip": "127.0.0.1", "transport": "non_http"},
                    "nmap_args": {
                        "scan_type": "-sT",
                        "ports": "80",
                        "skip_discovery": True,
                        "output_mode": "xml_file",
                    },
                    "timeout_seconds": 30,
                },
            )
        )
        self.assertEqual(submitted["execution"]["overall_result"], "recorded_success")
        eid = submitted["execution"]["execution_id"]
        self.assertNotIn("supervisor_run_token", submitted["execution"])
        self.assertNotIn("supervisor_run_token", json.dumps(submitted))

        status = self._tool_payload(
            self._tool("execution_status", {"execution_id": eid})
        )
        self.assertNotIn("supervisor_run_token", json.dumps(status))
        self.assertEqual(status["execution"]["execution_id"], eid)

        ingested = self._tool_payload(
            self._tool(
                "nmap_results_ingest",
                {"execution_id": eid, "engagement_id": "eng_s1d"},
            )
        )
        self.assertTrue(ingested["ok"])
        self.assertGreaterEqual(ingested["findings_count"], 1)

        findings = self._tool_payload(self._tool("findings_list", {}))
        self.assertGreaterEqual(findings["count"], 1)
        for f in findings["findings"]:
            if f["source_run_id"] == eid and f["status"] != "duplicate":
                self.assertIn(f["status"], ("observed", "suspected"))

        rep_json = self._tool_payload(
            self._tool(
                "report_generate",
                {"execution_id": eid, "format": "json"},
            )
        )
        self.assertIn("report", rep_json)
        self.assertIn("nmap_scan_results", rep_json["report"])

        rep_md = self._tool_payload(
            self._tool(
                "report_generate",
                {"execution_id": eid, "format": "markdown"},
            )
        )
        self.assertIn("# Nmap Scan Results Report", rep_md["report"])

        # Cancel on terminal job is non-fatal already_terminal
        cancel = self._tool_payload(
            self._tool("execution_cancel", {"execution_id": eid})
        )
        self.assertTrue(cancel["ok"])

        types = self._audit_types()
        self.assertIn("mcp_tool_called", types)
        # Force a deny for audit
        self._tool("findings_list", {}, auth="bad")
        types2 = self._audit_types()
        self.assertIn("mcp_tool_denied", types2)

    def test_stdio_roundtrip(self):
        # Fresh server without auth for simpler stdio pump
        srv = FoundationMcpServer(self.store, self.router, auth_token=None)
        req = json.dumps(
            {"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {}},
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        stdin = io.BytesIO(req)
        stdout = io.BytesIO()
        # Single-line serve: feed one line then EOF
        srv.serve_stdio(stdin=stdin, stdout=stdout)
        out = stdout.getvalue().decode("utf-8").strip()
        msg = json.loads(out)
        self.assertEqual(msg["id"], 7)
        self.assertEqual(msg["result"], {})


if __name__ == "__main__":
    unittest.main()
