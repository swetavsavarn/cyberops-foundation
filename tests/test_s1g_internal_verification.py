"""S1-G internal verification — static invariants + real stdio cross-layer checks."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from cyberops_foundation.execution.intent import ExecutionConfig
from cyberops_foundation.execution.kali import KaliExecutionCoordinator, KaliSshConfig
from cyberops_foundation.execution.router import ExecutionRouter
from cyberops_foundation.execution.trust import validate_trusted_owner_writable_prefixes
from cyberops_foundation.mcp.protocol import (
    AUTH_REQUIRED,
    INVALID_REQUEST,
    MAX_JSONRPC_LINE_BYTES,
    encode_line,
    parse_response_line,
    read_bounded_stdio_line,
)
from cyberops_foundation.mcp.schemas import FORBIDDEN_TOOL_NAMES, TOOL_SPECS
from cyberops_foundation.mcp.server import FoundationMcpServer
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.store import FoundationStore
from cyberops_foundation.workflow import (
    GovernedAssessmentWorkflow,
    McpJsonRpcClient,
    WorkflowRequest,
)

_PKG_ROOT = Path(__file__).resolve().parents[1] / "cyberops_foundation"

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

_EXTRA_FORBIDDEN_TOOL_PATTERNS = (
    re.compile(r"^approve"),
    re.compile(r"^confirm"),
    re.compile(r"run_command"),
    re.compile(r"ssh_exec"),
    re.compile(r"^shell$"),
    re.compile(r"^exec$"),
)


def _scope(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_s1g",
        "config_version": 1,
        "name": "s1g-verify",
        "targets": {
            "domains": ["localhost"],
            "ipv4": ["10.0.0.0/8", "127.0.0.0/8"],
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
    ]
    for parent in real_py.parents:
        trusted.append(str(parent) + "/")
        if parent.name in ("Cellar", "Frameworks", "Users"):
            break
    return validate_trusted_owner_writable_prefixes(trusted)


def _write_nmap_stub(path: Path, fixture_xml: bytes) -> None:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        f"FIXTURE = bytes.fromhex({fixture_xml.hex()!r})\n"
        "argv = sys.argv[1:]\n"
        "if '-oX' in argv:\n"
        "    i = argv.index('-oX')\n"
        "    out = argv[i+1]\n"
        "    if out != '-':\n"
        "        Path(out).write_bytes(FIXTURE)\n"
        "print('STUB_OK')\n"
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


def _make_identity(tmp: Path) -> tuple[Path, Path]:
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


def _iter_package_py_files() -> list[Path]:
    return sorted(
        p
        for p in _PKG_ROOT.rglob("*.py")
        if "__pycache__" not in p.parts
    )


class StaticSecurityInvariants(unittest.TestCase):
    def test_zero_shell_true_eval_exec_unsafe_yaml(self):
        shell_hits: list[str] = []
        eval_hits: list[str] = []
        exec_hits: list[str] = []
        yaml_hits: list[str] = []
        for path in _iter_package_py_files():
            src = path.read_text(encoding="utf-8")
            rel = str(path.relative_to(_PKG_ROOT.parent))
            try:
                tree = ast.parse(src, filename=rel)
            except SyntaxError as exc:
                self.fail(f"syntax error in {rel}: {exc}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # shell=True keyword
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            if kw.value.value is True:
                                shell_hits.append(f"{rel}:{node.lineno}")
                    # eval( / exec(
                    func = node.func
                    if isinstance(func, ast.Name) and func.id == "eval":
                        eval_hits.append(f"{rel}:{node.lineno}")
                    if isinstance(func, ast.Name) and func.id == "exec":
                        exec_hits.append(f"{rel}:{node.lineno}")
                    # yaml.load(  (not safe_load)
                    if isinstance(func, ast.Attribute) and func.attr == "load":
                        if isinstance(func.value, ast.Name) and func.value.id == "yaml":
                            yaml_hits.append(f"{rel}:{node.lineno}")
        self.assertEqual(shell_hits, [], f"shell=True found: {shell_hits}")
        self.assertEqual(eval_hits, [], f"eval( found: {eval_hits}")
        self.assertEqual(exec_hits, [], f"exec( found: {exec_hits}")
        self.assertEqual(yaml_hits, [], f"yaml.load( found: {yaml_hits}")

    def test_no_active_strict_host_key_disable(self):
        """StrictHostKeyChecking=no / accept-new only allowed in denylist checks."""
        violations: list[str] = []
        for path in _iter_package_py_files():
            rel = str(path.relative_to(_PKG_ROOT.parent))
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1
            ):
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                lowered = line.lower()
                has_no = "StrictHostKeyChecking=no" in line
                has_accept = "accept-new" in lowered
                if not (has_no or has_accept):
                    continue
                # Allow explicit refusal / denylist membership checks only.
                allow = any(
                    tok in line
                    for tok in (
                        " in ",
                        "refusing",
                        "raise ",
                        "if ",
                        "assert ",
                        "not in",
                    )
                )
                if not allow:
                    violations.append(f"{rel}:{lineno}:{stripped[:120]}")
        self.assertEqual(violations, [], f"unsafe SSH host-key flags: {violations}")

    def test_no_forbidden_mcp_tools_registered(self):
        for name in TOOL_SPECS:
            self.assertNotIn(name, FORBIDDEN_TOOL_NAMES)
            for pat in _EXTRA_FORBIDDEN_TOOL_PATTERNS:
                self.assertIsNone(
                    pat.search(name),
                    f"forbidden-pattern tool registered: {name}",
                )


class BoundedStdioUnit(unittest.TestCase):
    def test_read_bounded_line_normal_and_oversized(self):
        normal = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}\n')
        line, exceeded = read_bounded_stdio_line(normal, max_bytes=10_000)
        self.assertFalse(exceeded)
        self.assertTrue(line and line.endswith(b"\n"))

        # Oversized then a second valid line on the same stream
        huge = b"{" + (b"a" * (MAX_JSONRPC_LINE_BYTES + 50)) + b"}\n"
        valid = b'{"jsonrpc":"2.0","id":2,"result":{}}\n'
        stream = io.BytesIO(huge + valid)
        line1, ex1 = read_bounded_stdio_line(stream, max_bytes=MAX_JSONRPC_LINE_BYTES)
        self.assertTrue(ex1)
        self.assertEqual(line1, b"")
        line2, ex2 = read_bounded_stdio_line(stream, max_bytes=MAX_JSONRPC_LINE_BYTES)
        self.assertFalse(ex2)
        self.assertEqual(parse_response_line(line2)["id"], 2)

    def test_serve_stdio_oversized_then_healthy(self):
        tmp = Path(tempfile.mkdtemp(prefix="s1g-bound-"))
        try:
            store = FoundationStore(tmp)
            store.initialize_keys()
            python = Path(sys.executable)
            if not python.is_absolute():
                python = python.resolve()
            stub = tmp / "nmap"
            _write_nmap_stub(stub, _MIN_NMAP_XML)
            router = ExecutionRouter(
                store,
                ExecutionConfig(
                    python_executable=str(python),
                    tool_executables={"nmap": str(Path(os.path.realpath(stub)))},
                    trusted_python_paths=[str(python)],
                    trusted_owner_writable_prefixes=_trusted_for(tmp, python),
                ),
            )
            server = FoundationMcpServer(store, router, auth_token=None)
            over = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"'
            over += b"A" * (MAX_JSONRPC_LINE_BYTES + 10)
            over += b'"}}\n'
            ok = encode_line(
                {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}}
            )
            stdin = io.BytesIO(over + ok)
            stdout = io.BytesIO()
            server.serve_stdio(stdin=stdin, stdout=stdout)
            lines = [
                ln for ln in stdout.getvalue().split(b"\n") if ln.strip()
            ]
            self.assertGreaterEqual(len(lines), 2)
            first = json.loads(lines[0])
            self.assertIn("error", first)
            self.assertEqual(first["error"]["code"], INVALID_REQUEST)
            self.assertIn("exceeds max size", first["error"]["message"])
            second = json.loads(lines[1])
            self.assertEqual(second.get("id"), 2)
            self.assertEqual(second.get("result"), {})
            store.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class CrossTargetRefusal(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1g-ref-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        cfg = load_scope_dict(_scope())
        self.store.activate_scope_config(self.store.save_scope_draft(cfg))
        python = Path(sys.executable)
        if not python.is_absolute():
            python = python.resolve()
        stub = self.tmp / "nmap-stub"
        _write_nmap_stub(stub, _MIN_NMAP_XML)
        self.router = ExecutionRouter(
            self.store,
            ExecutionConfig(
                python_executable=str(python),
                tool_executables={"nmap": str(Path(os.path.realpath(stub)))},
                trusted_python_paths=[str(python)],
                trusted_owner_writable_prefixes=_trusted_for(self.tmp, python),
            ),
        )
        identity, known = _make_identity(self.tmp)
        call_log = self.tmp / "ssh.jsonl"
        fixture = self.tmp / "fx.xml"
        fixture.write_bytes(_MIN_NMAP_XML)
        ssh = self.tmp / "ssh"
        _write_ssh_stub(ssh, call_log=call_log, fixture_xml=fixture)
        remote = self.tmp / "remote-work"
        remote.mkdir()
        self.kali = KaliExecutionCoordinator(
            self.store,
            KaliSshConfig(
                host="192.168.64.2",
                user="kali",
                identity_file=str(identity),
                known_hosts_file=str(known),
                ssh_executable=str(ssh),
                remote_work_base=str(remote),
            ),
        )
        self.server = FoundationMcpServer(
            self.store,
            self.router,
            auth_token="s1g-ref-token",
            kali_coordinator=self.kali,
        )
        self.client = McpJsonRpcClient(server=self.server, auth_token="s1g-ref-token")
        self.wf = GovernedAssessmentWorkflow(self.client)
        self._submit = 0
        orig = self.server._tool_nmap_scan_submit

        def counted(args):
            self._submit += 1
            return orig(args)

        self.server._tool_nmap_scan_submit = counted  # type: ignore[method-assign]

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

    def _base_req(self, **over) -> WorkflowRequest:
        base = dict(
            engagement_id="eng_s1g",
            client_request_id="x",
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
        )
        base.update(over)
        return WorkflowRequest(**base)

    def test_out_of_scope_refused_local_and_kali_zero_scans(self):
        for target in ("local", "kali"):
            self._submit = 0
            result = self.wf.run(
                self._base_req(
                    client_request_id=f"oos-{target}",
                    execution_target=target,
                    target={"ip": "8.8.8.8", "transport": "non_http"},
                )
            )
            self.assertEqual(result.status, "blocked_by_scope", msg=target)
            self.assertEqual(self._submit, 0, msg=target)

    def test_policy_smuggling_refused_local_and_kali(self):
        for target in ("local", "kali"):
            result = self.wf.run(
                self._base_req(
                    client_request_id=f"smuggle-{target}",
                    execution_target=target,
                    policy_method="passive_recon",
                    nmap_args={
                        "scan_type": "-sT",
                        "ports": "80",
                        "skip_discovery": True,
                    },
                )
            )
            self.assertEqual(result.status, "refused", msg=target)


class StdioCrossLayerE2E(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1g-stdio-"))
        self.auth = "s1g-stdio-secret-token-do-not-leak"
        self.proc: subprocess.Popen[bytes] | None = None
        self.client: McpJsonRpcClient | None = None

        store = FoundationStore(self.tmp)
        store.initialize_keys()
        store.activate_scope_config(store.save_scope_draft(load_scope_dict(_scope())))
        store.close()

        stub = self.tmp / "nmap-stub"
        _write_nmap_stub(stub, _MIN_NMAP_XML)
        # Keep venv executable path (do not Path.resolve() through Homebrew symlink —
        # that drops site-packages / PyYAML for the MCP child).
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
        self.config_path.write_text(json.dumps(exec_cfg, indent=2) + "\n", encoding="utf-8")

        env = os.environ.copy()
        env["PYTHONPATH"] = str(_PKG_ROOT.parent) + (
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
        # Fail fast if the MCP child died on startup (e.g. missing deps).
        time.sleep(0.15)
        if self.proc.poll() is not None:
            err = b""
            if self.proc.stderr is not None:
                err = self.proc.stderr.read() or b""
            raise RuntimeError(
                f"MCP subprocess exited early code={self.proc.returncode}: "
                f"{err.decode('utf-8', errors='replace')[:2000]}"
            )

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

    def test_unauthenticated_tools_call_fails_32001(self):
        assert self.client is not None and self.proc is not None
        self.client.initialize()
        # Craft tools/call without auth via raw write
        req = {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "findings_list", "arguments": {}},
        }
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(encode_line(req))
        self.proc.stdin.flush()
        raw, exceeded = read_bounded_stdio_line(self.proc.stdout)
        self.assertFalse(exceeded)
        self.assertIsNotNone(raw)
        resp = parse_response_line(raw or b"")
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], AUTH_REQUIRED)

    def test_oversized_line_then_valid_request_on_same_connection(self):
        assert self.client is not None and self.proc is not None
        self.client.initialize()
        assert self.proc.stdin is not None and self.proc.stdout is not None
        over = (
            b'{"jsonrpc":"2.0","id":50,"method":"ping","params":{"pad":"'
            + (b"B" * (MAX_JSONRPC_LINE_BYTES + 64))
            + b'"}}\n'
        )
        self.proc.stdin.write(over)
        self.proc.stdin.flush()
        raw, exceeded = read_bounded_stdio_line(self.proc.stdout)
        self.assertFalse(exceeded)  # error response itself is small
        resp = parse_response_line(raw or b"")
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], INVALID_REQUEST)
        self.assertIn("exceeds max size", resp["error"]["message"])
        # Subsequent authenticated call still works on same stdio session
        listed = self.client.call_tool("findings_list", {})
        self.assertTrue(listed.get("ok"))

    def test_governed_workflow_over_real_stdio_fact_boundary(self):
        assert self.client is not None
        wf = GovernedAssessmentWorkflow(self.client)
        result = wf.run(
            WorkflowRequest(
                engagement_id="eng_s1g",
                client_request_id="s1g-e2e-1",
                target={"ip": "10.0.0.5", "transport": "non_http"},
                policy_method="active_web_scanning",
                nmap_args={
                    "scan_type": "-sT",
                    "ports": "80",
                    "skip_discovery": True,
                    "output_mode": "xml_file",
                },
                execution_target="local",
                timeout_seconds=60,
                report_format="markdown",
            )
        )
        self.assertEqual(result.status, "completed", msg=result.error or result.refusal_reason)
        self.assertIsNotNone(result.ai_triage)
        self.assertIs(result.ai_triage["authoritative"], False)
        self.assertIs(result.ai_triage["cannot_confirm_findings"], True)
        blob = json.dumps(result.to_dict())
        self.assertNotIn(self.auth, blob)
        self.assertNotIn("auth_token", blob)

        # Release MCP lock, reopen store for DB / vault assertions
        try:
            self.client.close()
        except Exception:
            pass
        self.client = None
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

        store = FoundationStore(self.tmp)
        try:
            findings = store.list_findings()
            self.assertGreater(len(findings), 0)
            for f in findings:
                self.assertIn(f.status.value, ("observed", "suspected", "duplicate"))
                self.assertNotIn(f.status.value, ("confirmed", "validated"))
            # Evidence vault integrity (paths are relative to evidence_root, not store root)
            rows = store._conn.execute(
                "SELECT evidence_id, sha256, relative_path FROM evidence"
            ).fetchall()
            self.assertGreater(len(rows), 0)
            for row in rows:
                self.assertTrue(store.verify_evidence(row["evidence_id"]))
                path = store.evidence_root / row["relative_path"]
                self.assertTrue(path.is_file(), msg=str(path))
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                self.assertEqual(digest, row["sha256"])
            audit = "\n".join(
                str(r["details_json"])
                for r in store._conn.execute(
                    "SELECT details_json FROM audit_events"
                ).fetchall()
            )
            self.assertNotIn(self.auth, audit)
            confirmed = store._conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE status IN ('confirmed','validated')"
            ).fetchone()["c"]
            self.assertEqual(int(confirmed), 0)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
