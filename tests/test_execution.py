"""Phase 4E-2B host execution engine tests (no external targets / no real Nmap)."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cyberops_foundation.execution.intent import (
    CaptureLimits,
    EvidenceRequirements,
    ExecutionConfig,
    ExecutionIntent,
)
from cyberops_foundation.execution.redact import SecretArgumentError, assert_no_secrets
from cyberops_foundation.execution.router import ExecutionError, ExecutionRouter
from cyberops_foundation.execution.states import IllegalTransitionError
from cyberops_foundation.execution.trust import (
    TrustConfigError,
    validate_trusted_owner_writable_prefixes,
)
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.scope_schema import TargetRef
from cyberops_foundation.store import FoundationStore


def _scope(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_exec",
        "config_version": 1,
        "name": "exec-test",
        "targets": {
            "domains": ["localhost"],
            "ipv4": ["127.0.0.0/8"],
            "ipv6": [],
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
        "approval_requirements": {"required_for": ["active_web_scanning"]},
    }
    base.update(over)
    return base


def _write_stub_tool(path: Path, *, body: str | None = None) -> Path:
    text = body or (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "print('STUB_SCAN_OK', ' '.join(sys.argv[1:]))\n"
        "sys.exit(0)\n"
    )
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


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


class ExecutionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="exec-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        cfg = load_scope_dict(_scope())
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)
        self.launch_log = self.tmp / "launch.log"
        # Stub records every invocation (proves no pre-authz --version).
        self.stub = _write_stub_tool(
            self.tmp / "nmap-stub",
            body=(
                "#!/usr/bin/env python3\n"
                "import os,sys\n"
                f"open({str(self.launch_log)!r},'a').write(' '.join(sys.argv)+'\\n')\n"
                "print('STUB_SCAN_OK', ' '.join(sys.argv[1:]))\n"
                "print('ENV_DUMP', repr(dict(os.environ)))\n"
                "sys.exit(0)\n"
            ),
        )
        self.python = Path(sys.executable)
        if not self.python.is_absolute():
            self.python = self.python.resolve()
        self.exec_cfg = ExecutionConfig(
            python_executable=str(self.python),
            tool_executables={"nmap": str(Path(os.path.realpath(self.stub)))},
            trusted_python_paths=[str(self.python)],
            trusted_owner_writable_prefixes=_trusted_for(self.tmp, self.python),
        )
        self.router = ExecutionRouter(self.store, self.exec_cfg)

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _intent(self, req_id: str, **kw) -> ExecutionIntent:
        defaults = dict(
            engagement_id="eng_exec",
            client_request_id=req_id,
            tool_id="nmap",
            policy_method="passive_recon",
            target=TargetRef(ip="127.0.0.1", transport="non_http"),
            args={"scan_type": "-sn"},
            http_method=None,
            timeout_seconds=30,
            capture=CaptureLimits(require_full_stdout=False),
            evidence=EvidenceRequirements(store_evidence=False),
        )
        defaults.update(kw)
        return ExecutionIntent(**defaults)


class TestMigration004(ExecutionCase):
    def test_execution_jobs_table_exists(self):
        rows = self.store._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='execution_jobs'"
        ).fetchall()
        self.assertEqual(len(rows), 1)
        vers = {
            r["version"]
            for r in self.store._conn.execute("SELECT version FROM schema_migrations")
        }
        self.assertIn(4, vers)
        self.assertIn(5, vers)
        cols = {
            r["name"]
            for r in self.store._conn.execute("PRAGMA table_info(execution_jobs)")
        }
        self.assertIn("argv_canonical_json", cols)
        self.assertNotIn("argv_redacted_json", cols)


class TestRedaction(unittest.TestCase):
    def test_secret_args_rejected(self):
        with self.assertRaises(SecretArgumentError):
            assert_no_secrets({"password": "x"})


class TestHappyPath(ExecutionCase):
    def test_recorded_success(self):
        result = self.router.submit(self._intent("req-ok-1"))
        self.assertEqual(result["overall_result"], "recorded_success")
        self.assertEqual(result["state"], "recorded_success")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        self.assertTrue((spool / "result.json").is_file())
        self.assertTrue((spool / "supervisor.json").is_file())
        out = (spool / "stdout.part").read_text(encoding="utf-8")
        self.assertIn("STUB_SCAN_OK", out)
        self.assertTrue(result["tool_version_resolved"].startswith("sha256:"))

    def test_idempotent_client_request(self):
        a = self.router.submit(self._intent("req-idem"))
        b = self.router.submit(self._intent("req-idem"))
        self.assertEqual(a["execution_id"], b["execution_id"])

    def test_closed_store_rejects(self):
        self.store.close()
        with self.assertRaises(Exception):
            self.router.submit(self._intent("req-closed"))


class TestConcurrency(ExecutionCase):
    def test_engagement_busy(self):
        slow = self.tmp / "slow-stub"
        slow.write_text(
            "#!/usr/bin/env python3\n"
            "import sys,time\n"
            "time.sleep(2)\n"
            "print('done')\n",
            encoding="utf-8",
        )
        slow.chmod(0o755)
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(slow)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        results = []

        def run(rid):
            try:
                results.append(router.submit(self._intent(rid, timeout_seconds=5)))
            except Exception as exc:
                results.append({"error": str(exc)})

        t1 = threading.Thread(target=run, args=("busy-a",))
        t1.start()
        time.sleep(0.3)
        t2 = threading.Thread(target=run, args=("busy-b",))
        t2.start()
        t1.join(timeout=30)
        t2.join(timeout=30)
        self.assertTrue(
            any(r.get("refusal_reason") == "engagement_busy" for r in results),
            msg=str(results),
        )
        self.assertTrue(
            any(r.get("overall_result") == "recorded_success" for r in results),
            msg=str(results),
        )


class TestAuthorization(ExecutionCase):
    def test_deny_exploitation(self):
        result = self.router.submit(
            self._intent("req-deny", policy_method="exploitation")
        )
        self.assertEqual(result["overall_result"], "refused")

    def test_denied_launches_zero_child_processes(self):
        """H1: denied requests must not launch the tool (including version probes)."""
        if self.launch_log.exists():
            self.launch_log.unlink()
        result = self.router.submit(
            self._intent("req-deny-zero", policy_method="exploitation")
        )
        self.assertEqual(result["overall_result"], "refused")
        self.assertFalse(
            self.launch_log.exists(),
            msg="tool stub was launched despite authorization denial",
        )

    def test_require_approval_without_id(self):
        result = self.router.submit(
            self._intent(
                "req-apr",
                policy_method="active_web_scanning",
                target=TargetRef(
                    url="https://localhost/",
                    transport="http",
                ),
                http_method="GET",
                approval_id=None,
            )
        )
        self.assertNotEqual(result.get("overall_result"), "recorded_success")


class TestCaptureTruncation(ExecutionCase):
    def test_required_truncation_not_success(self):
        big = self.tmp / "big-stub"
        big.write_text(
            "#!/usr/bin/env python3\nprint('X'*5000)\n",
            encoding="utf-8",
        )
        big.chmod(0o755)
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(big)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        result = router.submit(
            self._intent(
                "req-trunc",
                capture=CaptureLimits(
                    stdout_max_bytes=100,
                    require_full_stdout=True,
                ),
            )
        )
        self.assertNotEqual(result["overall_result"], "recorded_success")
        self.assertEqual(result.get("capture_truncated"), 1)

    def test_optional_truncation_warnings(self):
        big = self.tmp / "big-stub2"
        big.write_text(
            "#!/usr/bin/env python3\nprint('Y'*5000)\n",
            encoding="utf-8",
        )
        big.chmod(0o755)
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(big)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        result = router.submit(
            self._intent(
                "req-trunc-opt",
                capture=CaptureLimits(
                    stdout_max_bytes=100,
                    require_full_stdout=False,
                ),
            )
        )
        self.assertEqual(result["overall_result"], "completed_with_warnings")


class TestRecovery(ExecutionCase):
    def test_spawn_reserved_abandon(self):
        from cyberops_foundation.schema import new_id, utc_now

        eid = new_id("exec")
        now = utc_now().isoformat()
        row = {
            "execution_id": eid,
            "engagement_id": "eng_exec",
            "client_request_id": "manual-reserved",
            "state": "spawn_reserved",
            "process_status": "not_started",
            "capture_status": "pending",
            "artifact_status": "not_required",
            "evidence_status": "not_required",
            "audit_status": "pending",
            "overall_result": "pending",
            "tool_id": "nmap",
            "adapter_id": "nmap_host",
            "adapter_version": "1.0.0",
            "tool_version_resolved": "stub",
            "executable_abs_path": str(self.stub),
            "executable_realpath": str(self.stub.resolve()),
            "executable_content_sha256": "a" * 64,
            "runner_id": "host_local",
            "runner_endpoint_fingerprint": "b" * 64,
            "env_profile_id": "default",
            "env_profile_fingerprint": "c" * 64,
            "cwd_policy_json": "{}",
            "policy_method": "passive_recon",
            "target_json": json.dumps({"ip": "127.0.0.1", "transport": "non_http"}),
            "http_method": None,
            "args_canonical_json": "{}",
            "evidence_requirements_json": "{}",
            "capture_limits_json": "{}",
            "timeout_seconds": 30,
            "invocation_digest": "d" * 64,
            "action_fingerprint": "e" * 64,
            "scope_hash": "f" * 64,
            "approval_id": None,
            "argv_canonical_json": "[]",
            "python_abs": str(self.python),
            "python_realpath": str(self.python),
            "python_identity": "g" * 64,
            "supervisor_module": "cyberops_foundation.execution.supervisor",
            "supervisor_import_path": "/x",
            "supervisor_content_sha256": "h" * 64,
            "process_marker": eid,
            "supervisor_run_token": "tok",
            "spool_path_rel": f"spool/execution/{eid}",
            "created_at": now,
            "updated_at": now,
        }
        status, _ = self.store._execution_reserve_or_busy(row)
        if status == "busy":
            self.skipTest("slot busy")
        out = self.router.recover(eid)
        self.assertEqual(out["overall_result"], "abandoned")

    def test_missing_spool_after_claimed_indeterminate(self):
        from cyberops_foundation.schema import new_id, utc_now

        result = self.router.submit(self._intent("req-for-indeterminate-setup"))
        self.assertIn(
            result["overall_result"], ("recorded_success", "completed_with_warnings")
        )
        eid = new_id("exec")
        now = utc_now().isoformat()

        def work(conn):
            conn.execute(
                "INSERT INTO execution_jobs("
                "execution_id,engagement_id,client_request_id,state,process_status,"
                "capture_status,artifact_status,evidence_status,audit_status,overall_result,"
                "tool_id,adapter_id,adapter_version,tool_version_resolved,"
                "executable_abs_path,executable_realpath,executable_content_sha256,"
                "runner_id,runner_endpoint_fingerprint,env_profile_id,env_profile_fingerprint,"
                "cwd_policy_json,policy_method,target_json,args_canonical_json,"
                "evidence_requirements_json,capture_limits_json,timeout_seconds,"
                "invocation_digest,action_fingerprint,scope_hash,argv_canonical_json,"
                "python_abs,python_realpath,python_identity,supervisor_module,"
                "supervisor_import_path,supervisor_content_sha256,process_marker,"
                "supervisor_run_token,spool_path_rel,created_at,updated_at"
                ") VALUES (" + ",".join(["?"] * 43) + ")",
                (
                    eid,
                    "eng_exec",
                    "claimed-no-spool",
                    "spawn_claimed",
                    "starting",
                    "pending",
                    "not_required",
                    "not_required",
                    "pending",
                    "pending",
                    "nmap",
                    "nmap_host",
                    "1.0.0",
                    "stub",
                    str(self.stub),
                    str(self.stub.resolve()),
                    "a" * 64,
                    "host_local",
                    "b" * 64,
                    "default",
                    "c" * 64,
                    "{}",
                    "passive_recon",
                    json.dumps({"ip": "127.0.0.1"}),
                    "{}",
                    "{}",
                    "{}",
                    30,
                    "d" * 64,
                    "e" * 64,
                    "f" * 64,
                    "[]",
                    str(self.python),
                    str(self.python),
                    "g" * 64,
                    "cyberops_foundation.execution.supervisor",
                    "/x",
                    "h" * 64,
                    eid,
                    "tok",
                    f"spool/execution/{eid}",
                    now,
                    now,
                ),
            )

        self.store._execution_txn(work)
        out = self.router.recover(eid)
        self.assertEqual(out["overall_result"], "indeterminate")


class TestAdapterValidation(ExecutionCase):
    def test_rejects_additional_args(self):
        with self.assertRaises(Exception):
            self.router.submit(
                self._intent(
                    "req-bad-args",
                    args={"scan_type": "-sn", "additional_args": "; rm"},
                )
            )

    def test_rejects_secret_field(self):
        with self.assertRaises(ExecutionError):
            self.router.submit(
                self._intent(
                    "req-secret", args={"scan_type": "-sn", "password": "x"}
                )
            )

    def test_scan_type_required(self):
        with self.assertRaises(Exception):
            self.router.submit(self._intent("req-noscan", args={}))

    def test_rejects_aggressive_scan_type(self):
        with self.assertRaises(Exception):
            self.router.submit(
                self._intent("req-agg", args={"scan_type": "-A"})
            )

    def test_url_hostname_validated(self):
        with self.assertRaises(Exception):
            self.router.submit(
                self._intent(
                    "req-bad-url",
                    target=TargetRef(
                        url="https://bad_host!/path",
                        transport="non_http",
                    ),
                    args={"scan_type": "-sn"},
                )
            )


class TestIntegrity(ExecutionCase):
    def test_world_writable_tool_rejected(self):
        bad = self.tmp / "ww-stub"
        bad.write_text("#!/usr/bin/env python3\nprint('x')\n", encoding="utf-8")
        bad.chmod(0o777)
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(bad)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        with self.assertRaises(ExecutionError):
            router.submit(self._intent("req-ww"))

    def test_untrusted_python_rejected(self):
        self.exec_cfg.trusted_python_paths = ["/nonexistent/python"]
        router = ExecutionRouter(self.store, self.exec_cfg)
        with self.assertRaises(ExecutionError):
            router.submit(self._intent("req-bad-py"))


class TestTrustConfig(unittest.TestCase):
    def test_empty_prefixes_rejected(self):
        with self.assertRaises(TrustConfigError):
            validate_trusted_owner_writable_prefixes([])

    def test_root_prefix_rejected(self):
        with self.assertRaises(TrustConfigError):
            validate_trusted_owner_writable_prefixes(["/"])

    def test_broad_users_rejected(self):
        with self.assertRaises(TrustConfigError):
            validate_trusted_owner_writable_prefixes(["/Users/"])

    def test_omitted_prefixes_fail_config(self):
        with self.assertRaises(ValueError):
            ExecutionConfig(
                python_executable=str(Path(sys.executable).absolute()),
                tool_executables={"nmap": "/usr/bin/true"},
                trusted_owner_writable_prefixes=[],
            )

    def test_max_active_ceiling_bounds(self):
        with self.assertRaises(ValueError):
            ExecutionConfig(
                python_executable=str(Path(sys.executable).absolute()),
                tool_executables={"nmap": "/opt/homebrew/bin/nmap"},
                trusted_owner_writable_prefixes=["/opt/homebrew/"],
                max_active_per_engagement=0,
            )
        with self.assertRaises(ValueError):
            ExecutionConfig(
                python_executable=str(Path(sys.executable).absolute()),
                tool_executables={"nmap": "/opt/homebrew/bin/nmap"},
                trusted_owner_writable_prefixes=["/opt/homebrew/"],
                max_active_per_engagement=33,
            )
        cfg = ExecutionConfig(
            python_executable=str(Path(sys.executable).absolute()),
            tool_executables={"nmap": "/opt/homebrew/bin/nmap"},
            trusted_owner_writable_prefixes=["/opt/homebrew/"],
            max_active_per_engagement=2,
        )
        self.assertEqual(cfg.max_active_per_engagement, 2)


class TestTimeout(ExecutionCase):
    def test_timeout_fails(self):
        slow = self.tmp / "timeout-stub"
        slow.write_text(
            "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
            encoding="utf-8",
        )
        slow.chmod(0o755)
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(slow)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        result = router.submit(self._intent("req-to", timeout_seconds=1))
        self.assertEqual(result["overall_result"], "failed")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        rj = json.loads((spool / "result.json").read_text(encoding="utf-8"))
        self.assertTrue(rj.get("timed_out"))
        self.assertFalse(rj.get("cancelled"))


class TestSupervisorUnit(unittest.TestCase):
    def test_abort_before_spawn(self):
        import subprocess
        from cyberops_foundation.execution.digest import sha256_hex
        from cyberops_foundation.execution.integrity import inspect_file
        import cyberops_foundation.execution.supervisor as sup_mod

        tmp = Path(tempfile.mkdtemp(prefix="sup-"))
        try:
            spool = tmp / "spool"
            spool.mkdir()
            (spool / "work").mkdir()
            stub = tmp / "tool"
            stub.write_text(
                "#!/usr/bin/env python3\nprint('ran')\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            stub_r = Path(os.path.realpath(stub))
            py = Path(sys.executable)
            prefixes = _trusted_for(tmp, py)
            py_id = inspect_file(
                str(py),
                require_executable=True,
                allow_owner_writable=True,
                trusted_owner_writable_prefixes=prefixes,
            )
            tool_id = inspect_file(
                str(stub_r),
                require_executable=True,
                allow_owner_writable=True,
                trusted_owner_writable_prefixes=prefixes,
            )
            sup_hash = sha256_hex(Path(sup_mod.__file__).resolve().read_bytes())
            argv = [tool_id.realpath, "-sn", "127.0.0.1"]
            cmd = [
                str(py),
                "-m",
                "cyberops_foundation.execution.supervisor",
                "--spool",
                str(spool),
                "--execution-id",
                "exec_abort",
                "--run-token",
                "tok",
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
                json.dumps(argv),
                "--timeout-seconds",
                "5",
            ]
            for p in prefixes:
                cmd.extend(["--trusted-ow-prefix", p])
            env = {
                "PATH": "/usr/bin:/bin",
                "LANG": "C",
                "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
            }
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            ready = json.loads(proc.stdout.readline())
            self.assertEqual(ready["type"], "READY")
            proc.stdin.write(json.dumps({"type": "ABORT", "reason": "test"}) + "\n")
            proc.stdin.flush()
            out, err = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 4)
            result = json.loads((spool / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result.get("error"), "aborted")
            self.assertFalse((spool / "child.json").exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_supervisor_rejects_empty_trust_prefixes(self):
        import subprocess
        from cyberops_foundation.execution.digest import sha256_hex
        import cyberops_foundation.execution.supervisor as sup_mod

        tmp = Path(tempfile.mkdtemp(prefix="sup-empty-"))
        try:
            spool = tmp / "spool"
            spool.mkdir()
            py = Path(sys.executable)
            cmd = [
                str(py),
                "-m",
                "cyberops_foundation.execution.supervisor",
                "--spool",
                str(spool),
                "--execution-id",
                "exec_x",
                "--run-token",
                "tok",
                "--expected-python-realpath",
                "/x",
                "--expected-python-sha256",
                "a" * 64,
                "--expected-supervisor-sha256",
                sha256_hex(Path(sup_mod.__file__).resolve().read_bytes()),
                "--expected-exec-realpath",
                "/y",
                "--expected-exec-sha256",
                "b" * 64,
                "--argv-json",
                "[]",
                "--timeout-seconds",
                "1",
            ]
            # No --trusted-ow-prefix → empty list → fail closed
            env = {
                "PATH": "/usr/bin:/bin",
                "LANG": "C",
                "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
            }
            proc = subprocess.run(
                cmd, capture_output=True, text=True, env=env, timeout=10
            )
            self.assertEqual(proc.returncode, 2)
            result = json.loads((spool / "result.json").read_text(encoding="utf-8"))
            self.assertIn("trust_config", result.get("error", ""))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestChildEnvironment(ExecutionCase):
    def test_child_env_excludes_run_token_and_parent_secrets(self):
        os.environ["CYBEROPS_PARENT_SECRET"] = "should-not-leak"
        try:
            result = self.router.submit(self._intent("req-env"))
            self.assertEqual(result["overall_result"], "recorded_success")
            spool = self.tmp / "spool" / "execution" / result["execution_id"]
            out = (spool / "stdout.part").read_text(encoding="utf-8")
            self.assertIn("ENV_DUMP", out)
            self.assertNotIn("CYBEROPS_RUN_TOKEN", out)
            self.assertNotIn("should-not-leak", out)
            self.assertNotIn("CYBEROPS_PARENT_SECRET", out)
        finally:
            os.environ.pop("CYBEROPS_PARENT_SECRET", None)


class TestReadyMismatch(ExecutionCase):
    def test_ready_mismatch_aborts_without_child(self):
        class _Pipe:
            def __init__(self, initial: str = ""):
                self._buf = io.StringIO(initial)
                self.writes: list[str] = []

            def readline(self):
                return self._buf.readline()

            def write(self, data):
                self.writes.append(data)
                return len(data)

            def flush(self):
                return None

            def close(self):
                return None

        class FakeProc:
            def __init__(self, ready_obj):
                self.pid = 424242
                self.stdin = _Pipe()
                self.stdout = _Pipe(json.dumps(ready_obj) + "\n")
                self.stderr = _Pipe()
                self._waited = False

            def communicate(self, timeout=None):
                self._waited = True
                return "", ""

            def kill(self):
                return None

            def wait(self, timeout=None):
                return 0

        ready = {
            "type": "READY",
            "run_token": "WRONG_TOKEN",
            "executable_realpath": "x",
            "executable_content_sha256": "y",
            "argv": [],
        }
        fake = FakeProc(ready)
        with mock.patch.object(
            self.router._runner, "start_supervisor", return_value=fake
        ):
            result = self.router.submit(self._intent("req-ready-mismatch"))
        self.assertEqual(result["overall_result"], "failed")
        self.assertEqual(result["error_summary"], "ready_mismatch")
        self.assertTrue(any("ABORT" in w for w in fake.stdin.writes))
        # No real child.json under spool (fake supervisor never wrote one)
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        self.assertFalse((spool / "child.json").exists())


class TestStateMachine(ExecutionCase):
    def test_illegal_transition_rejected(self):
        result = self.router.submit(self._intent("req-sm-base"))
        eid = result["execution_id"]
        with self.assertRaises(IllegalTransitionError):
            self.store._execution_transition(
                eid, {"recorded_success"}, "running"
            )

    def test_finalization_cas_no_overwrite(self):
        result = self.router.submit(self._intent("req-cas"))
        eid = result["execution_id"]
        self.assertEqual(result["state"], "recorded_success")
        # Attempting to move from running (not current) must fail CAS
        ok = self.store._execution_transition(
            eid,
            {"running"},
            "finalize_pending",
        )
        self.assertFalse(ok)
        again = self.store._execution_get(eid)
        self.assertEqual(again["state"], "recorded_success")

    def test_update_cannot_set_state(self):
        result = self.router.submit(self._intent("req-upd"))
        with self.assertRaises(ValueError):
            self.store._execution_update(
                result["execution_id"], state="failed", overall_result="failed"
            )


class TestPublicApiSurface(unittest.TestCase):
    def test_execution_not_in_package_all(self):
        import cyberops_foundation as pkg

        self.assertNotIn("ExecutionRouter", pkg.__all__)
        self.assertNotIn("ExecutionIntent", pkg.__all__)


if __name__ == "__main__":
    unittest.main()
