"""S1-F AI end-to-end workflow tests — offline (nmap stub + fake ssh)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from cyberops_foundation.execution.intent import ExecutionConfig
from cyberops_foundation.execution.kali import KaliExecutionCoordinator, KaliSshConfig
from cyberops_foundation.execution.router import ExecutionRouter
from cyberops_foundation.execution.trust import validate_trusted_owner_writable_prefixes
from cyberops_foundation.mcp.protocol import (
    INVALID_REQUEST,
    JsonRpcError,
    parse_line,
    parse_response_line,
)
from cyberops_foundation.mcp.schemas import FORBIDDEN_TOOL_NAMES
from cyberops_foundation.mcp.server import FoundationMcpServer
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.store import FoundationStore
from cyberops_foundation.workflow import (
    DeterministicAiTriage,
    GovernedAssessmentWorkflow,
    McpJsonRpcClient,
    WorkflowRequest,
)
from cyberops_foundation.workflow.triage import AiTriageError

_MIN_NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -p 80 10.0.0.5" start="1700000000" version="7.94" xmloutputversion="1.05">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" conf="10"/>
        <script id="http-vuln-cve2017-1001000" output="VULNERABLE: Sample">
          <table key="CVE-2017-1001000"><elem key="state">VULNERABLE</elem></table>
        </script>
      </port>
    </ports>
  </host>
  <runstats>
    <finished time="1700000010" exit="success"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>
"""


def _scope(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_s1f",
        "config_version": 1,
        "name": "s1f-workflow",
        "targets": {
            "domains": ["localhost"],
            "ipv4": ["10.0.0.0/8", "127.0.0.0/8"],
            "ipv6": ["::1/128", "2001:db8::/32"],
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
    ]
    for parent in real_py.parents:
        trusted.append(str(parent) + "/")
        if parent.name in ("Cellar", "Frameworks", "hexstrike-ai", "Users"):
            break
    return validate_trusted_owner_writable_prefixes(trusted)


def _write_nmap_stub(path: Path, fixture_xml: bytes) -> None:
    # Embed fixture as hex to avoid quoting pain
    hex_xml = fixture_xml.hex()
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        f"FIXTURE = bytes.fromhex({hex_xml!r})\n"
        "argv = sys.argv[1:]\n"
        "if '-oX' in argv:\n"
        "    i = argv.index('-oX')\n"
        "    out = argv[i+1]\n"
        "    if out != '-':\n"
        "        Path(out).write_bytes(FIXTURE)\n"
        "print('STUB_OK', ' '.join(argv))\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def _write_ssh_stub(path: Path, *, call_log: Path, fixture_xml: Path) -> None:
    script = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import json, os, re, shutil, sys
        from pathlib import Path
        CALL_LOG = Path({str(call_log)!r})
        FIXTURE = Path({str(fixture_xml)!r})
        argv = sys.argv[1:]
        remote = argv[argv.index("--") + 1] if "--" in argv else (argv[-1] if argv else "")
        with CALL_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps({{"remote": remote}}) + "\\n")
        def extract_after(prefix):
            m = re.search(re.escape(prefix) + r"\\s+'([^']+)'", remote)
            if m: return m.group(1)
            m = re.search(re.escape(prefix) + r"\\s+(\\S+)", remote)
            return m.group(1) if m else None
        if "exec /usr/bin/nmap" in remote:
            wd = extract_after("mkdir -p --") or extract_after("cd --")
            p = Path(wd); p.mkdir(parents=True, exist_ok=True)
            (p / "cyberops.pid").write_text("1\\n")
            (p / "nmap.xml").write_bytes(FIXTURE.read_bytes())
            sys.exit(0)
        if remote.startswith("cat"):
            sys.stdout.buffer.write(Path(extract_after("cat --") or extract_after("cat")).read_bytes())
            sys.exit(0)
        if "rm -rf" in remote or "kill -TERM" in remote:
            wd = extract_after("rm -rf --") or extract_after("rm -rf")
            if wd: shutil.rmtree(wd, ignore_errors=True)
            sys.exit(0)
        sys.exit(3)
        """
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def _make_identity_and_known_hosts(tmp: Path) -> tuple[Path, Path]:
    identity = tmp / "id_ed25519"
    identity.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    os.chmod(identity, 0o600)
    known = tmp / "known_hosts"
    known.write_text(
        "192.168.64.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForOfflineTests\n"
    )
    os.chmod(known, 0o644)
    return identity, known


class WorkflowCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1f-wf-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        self.auth = "s1f-secret-token-do-not-leak"
        self._nmap_submit_count = 0

        stub = self.tmp / "nmap-stub"
        _write_nmap_stub(stub, _MIN_NMAP_XML)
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

        # Kali fake-ssh
        self.identity, self.known = _make_identity_and_known_hosts(self.tmp)
        self.call_log = self.tmp / "ssh_calls.jsonl"
        self.fixture = self.tmp / "fixture.xml"
        self.fixture.write_bytes(_MIN_NMAP_XML)
        self.ssh_stub = self.tmp / "ssh"
        _write_ssh_stub(self.ssh_stub, call_log=self.call_log, fixture_xml=self.fixture)
        self.remote_base = self.tmp / "remote-work"
        self.remote_base.mkdir()
        kali_cfg = KaliSshConfig(
            host="192.168.64.2",
            user="kali",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known),
            ssh_executable=str(self.ssh_stub),
            remote_work_base=str(self.remote_base),
        )
        self.kali = KaliExecutionCoordinator(self.store, kali_cfg)

        self._activate_scope(_scope())
        self.server = FoundationMcpServer(
            self.store,
            self.router,
            auth_token=self.auth,
            kali_coordinator=self.kali,
        )
        # Count nmap_scan_submit calls via wrap
        orig = self.server._tool_nmap_scan_submit

        def counted(args):
            self._nmap_submit_count += 1
            return orig(args)

        self.server._tool_nmap_scan_submit = counted  # type: ignore[method-assign]
        self.client = McpJsonRpcClient(server=self.server, auth_token=self.auth)
        self.workflow = GovernedAssessmentWorkflow(self.client)

    def _activate_scope(self, scope_dict: dict) -> None:
        cfg = load_scope_dict(scope_dict)
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)

    def tearDown(self):
        try:
            self.client.close()
        except Exception:
            pass
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, **over) -> WorkflowRequest:
        base = dict(
            engagement_id="eng_s1f",
            client_request_id="wf-1",
            target={"ip": "10.0.0.5", "transport": "non_http"},
            policy_method="active_web_scanning",
            nmap_args={
                "scan_type": "-sT",
                "ports": "80",
                "skip_discovery": True,
                "output_mode": "xml_file",
            },
            execution_target="local",
            timeout_seconds=30,
            report_format="markdown",
        )
        base.update(over)
        return WorkflowRequest(**base)

    def _audit_blob(self) -> str:
        rows = self.store._conn.execute(
            "SELECT details_json FROM audit_events"
        ).fetchall()
        return "\n".join(str(r["details_json"]) for r in rows)

    def _confirmed_count(self) -> int:
        rows = self.store._conn.execute(
            "SELECT COUNT(*) AS c FROM findings WHERE status = ?", ("confirmed",)
        ).fetchone()
        return int(rows["c"])


class LocalE2E(WorkflowCase):
    def test_local_end_to_end_mcp_workflow(self):
        result = self.workflow.run(self._req(client_request_id="local-e2e"))
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.execution_target, "local")
        self.assertIsNotNone(result.execution_id)
        self.assertGreater(result.findings_count, 0)
        for f in result.findings:
            self.assertIn(f["status"], ("observed", "suspected"))
        self.assertIsNotNone(result.ai_triage)
        self.assertIs(result.ai_triage["authoritative"], False)
        self.assertIs(result.ai_triage["cannot_confirm_findings"], True)
        self.assertEqual(self._confirmed_count(), 0)
        step_names = [s["step"] for s in result.steps_trace]
        self.assertEqual(
            step_names[:3],
            ["initialize", "tools/list", "scope_check_preview"],
        )
        self.assertIn("ai_triage", step_names)


class KaliE2E(WorkflowCase):
    def test_kali_end_to_end_with_fake_ssh(self):
        result = self.workflow.run(
            self._req(client_request_id="kali-e2e", execution_target="kali")
        )
        self.assertEqual(result.status, "completed", msg=result.error or result.refusal_reason)
        self.assertEqual(result.execution_target, "kali")
        self.assertIsNotNone(result.execution_id)
        xml = (
            self.tmp
            / "spool"
            / "execution"
            / result.execution_id
            / "work"
            / "nmap.xml"
        )
        self.assertTrue(xml.is_file())
        self.assertGreater(result.findings_count, 0)
        self.assertIs(result.ai_triage["authoritative"], False)
        self.assertGreater(self._nmap_submit_count, 0)
        # SSH stub was used
        self.assertTrue(self.call_log.is_file())
        self.assertGreater(self.call_log.stat().st_size, 0)


class FailClosed(WorkflowCase):
    def test_out_of_scope_blocked_zero_scans(self):
        result = self.workflow.run(
            self._req(
                client_request_id="oos",
                target={"ip": "8.8.8.8", "transport": "non_http"},
            )
        )
        self.assertEqual(result.status, "blocked_by_scope")
        self.assertEqual(self._nmap_submit_count, 0)
        self.assertIsNone(result.execution_id)

    def test_approval_required_halts(self):
        self._activate_scope(
            _scope(
                approval_requirements={"required_for": ["active_web_scanning"]},
            )
        )
        # Rebuild server against same store/router after scope change
        self.server = FoundationMcpServer(
            self.store,
            self.router,
            auth_token=self.auth,
            kali_coordinator=self.kali,
        )
        orig = self.server._tool_nmap_scan_submit

        def counted(args):
            self._nmap_submit_count += 1
            return orig(args)

        self.server._tool_nmap_scan_submit = counted  # type: ignore[method-assign]
        self.client = McpJsonRpcClient(server=self.server, auth_token=self.auth)
        self.workflow = GovernedAssessmentWorkflow(self.client)
        self._nmap_submit_count = 0

        result = self.workflow.run(self._req(client_request_id="need-appr"))
        self.assertEqual(result.status, "needs_owner_approval")
        self.assertEqual(self._nmap_submit_count, 0)

    def test_policy_method_smuggling_refused(self):
        result = self.workflow.run(
            self._req(
                client_request_id="smuggle",
                policy_method="passive_recon",
                nmap_args={
                    "scan_type": "-sT",
                    "ports": "80",
                    "skip_discovery": True,
                },
            )
        )
        self.assertEqual(result.status, "refused")
        # Preview may allow passive_recon; submit fails closed
        self.assertIsNotNone(result.refusal_reason or result.error)


class FactVsAi(WorkflowCase):
    def test_ai_triage_non_authoritative_and_no_confirmed_rows(self):
        result = self.workflow.run(self._req(client_request_id="fact-ai"))
        self.assertEqual(result.status, "completed")
        triage = result.ai_triage
        self.assertIs(triage["authoritative"], False)
        self.assertIs(triage["cannot_confirm_findings"], True)
        self.assertEqual(triage["generated_by"], "ai_triage_v1")
        self.assertEqual(self._confirmed_count(), 0)
        dumped = json.dumps(result.to_dict())
        self.assertNotIn("CONFIRMED", dumped)
        # Unit guard on triage itself
        with self.assertRaises(AiTriageError):
            DeterministicAiTriage().analyze(
                [{"finding_id": "x", "status": "confirmed", "title": "bad"}],
                {},
            )


class AuthIsolation(WorkflowCase):
    def test_auth_token_never_leaks_into_result_or_audit(self):
        result = self.workflow.run(self._req(client_request_id="auth-iso"))
        self.assertEqual(result.status, "completed")
        blob = json.dumps(result.to_dict())
        self.assertNotIn(self.auth, blob)
        self.assertNotIn("auth_token", blob)
        audit = self._audit_blob()
        self.assertNotIn(self.auth, audit)


class ForbiddenToolsAbsent(WorkflowCase):
    def test_tools_list_has_no_forbidden(self):
        self.client.initialize()
        tools = self.client.tools_list()
        names = {t["name"] for t in tools}
        for bad in FORBIDDEN_TOOL_NAMES:
            self.assertNotIn(bad, names)


class ProtocolResponseParsing(unittest.TestCase):
    def test_parse_response_line_accepts_result_rejects_request_shape(self):
        ok = parse_response_line(
            b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n'
        )
        self.assertEqual(ok["result"], {"ok": True})
        err = parse_response_line(
            b'{"jsonrpc":"2.0","id":2,"error":{"code":-32600,"message":"x"}}\n'
        )
        self.assertEqual(err["error"]["code"], -32600)
        with self.assertRaises(JsonRpcError) as ctx:
            parse_response_line(b'{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}\n')
        self.assertEqual(ctx.exception.code, INVALID_REQUEST)
        # Requests still require method
        with self.assertRaises(JsonRpcError):
            parse_line(b'{"jsonrpc":"2.0","id":1,"result":{}}\n')


class StdioSubprocessClient(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1f-stdio-"))
        self.auth = "s1f-stdio-auth-token"
        self.proc: subprocess.Popen[bytes] | None = None
        self.client: McpJsonRpcClient | None = None

        # Prepare store then release exclusive lock so the MCP child can open it.
        store = FoundationStore(self.tmp)
        store.initialize_keys()
        cfg = load_scope_dict(_scope())
        cid = store.save_scope_draft(cfg)
        store.activate_scope_config(cid)
        store.close()

        stub = self.tmp / "nmap-stub"
        _write_nmap_stub(stub, _MIN_NMAP_XML)
        python = Path(sys.executable)
        if not python.is_absolute():
            python = python.resolve()
        exec_cfg = {
            "python_executable": str(python),
            "tool_executables": {"nmap": str(Path(os.path.realpath(stub)))},
            "trusted_python_paths": [str(python)],
            "trusted_owner_writable_prefixes": _trusted_for(self.tmp, python),
            "auth_token": self.auth,
        }
        self.config_path = self.tmp / "exec_config.json"
        self.config_path.write_text(
            json.dumps(exec_cfg, indent=2) + "\n", encoding="utf-8"
        )

        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1]) + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        self.proc = subprocess.Popen(
            [
                str(python),
                "-m",
                "cyberops_foundation.mcp",
                "--store-root",
                str(self.tmp),
                "--config-json",
                str(self.config_path),
                "--auth-token",
                self.auth,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.client = McpJsonRpcClient(process=self.proc, auth_token=self.auth)

    def tearDown(self):
        if self.client is not None:
            try:
                self.client.close()
            except Exception:
                pass
        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=5)
                except Exception:
                    pass
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_stdio_subprocess_client_roundtrip(self):
        assert self.client is not None
        assert self.proc is not None
        init = self.client.initialize()
        self.assertEqual(init["serverInfo"]["name"], "cyberops-foundation-mcp")

        tools = self.client.tools_list()
        names = {t["name"] for t in tools if isinstance(t, dict)}
        self.assertIn("findings_list", names)
        for bad in FORBIDDEN_TOOL_NAMES:
            self.assertNotIn(bad, names)

        findings = self.client.call_tool("findings_list", {})
        self.assertTrue(findings.get("ok"))
        self.assertIn("findings", findings)
        self.assertEqual(findings.get("count"), 0)
        self.assertEqual(self.proc.poll(), None)  # still running


if __name__ == "__main__":
    unittest.main()
