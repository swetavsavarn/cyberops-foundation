"""S1-A Foundation Hardening focused tests (no network scans / no live lab)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cyberops_foundation.execution.intent import (
    CaptureLimits,
    EvidenceRequirements,
    ExecutionConfig,
    ExecutionIntent,
)
from cyberops_foundation.execution.router import ExecutionError, ExecutionRouter
from cyberops_foundation.execution.trust import (
    TrustConfigError,
    normalize_trusted_prefix,
    realpath_is_trusted,
    validate_trusted_owner_writable_prefixes,
)
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.scope_schema import TargetRef
from cyberops_foundation.store import FoundationStore


def _scope(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_s1a",
        "config_version": 1,
        "name": "s1a-test",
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


def _write_stub(path: Path, body: str | None = None) -> Path:
    text = body or (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "print('OK')\n"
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


class S1ACase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1a-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        cfg = load_scope_dict(_scope())
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)
        self.stub = _write_stub(self.tmp / "nmap-stub")
        self.python = Path(sys.executable)
        if not self.python.is_absolute():
            self.python = self.python.resolve()
        self.exec_cfg = ExecutionConfig(
            python_executable=str(self.python),
            tool_executables={"nmap": str(Path(os.path.realpath(self.stub)))},
            trusted_python_paths=[str(self.python)],
            trusted_owner_writable_prefixes=_trusted_for(self.tmp, self.python),
            spool_ttl_days=7,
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
            engagement_id="eng_s1a",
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


class TestMigration006(S1ACase):
    def test_s1a_tables_present(self):
        names = {
            r["name"]
            for r in self.store._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertIn("execution_rate_buckets", names)
        self.assertIn("spool_cleanup_audit", names)
        cols = {
            r["name"]
            for r in self.store._conn.execute("PRAGMA table_info(execution_jobs)")
        }
        self.assertIn("cancel_requested_at", cols)
        self.assertIn("cancel_outcome", cols)
        self.assertIn("cancelled_at", cols)


class TestTrustRealpath(unittest.TestCase):
    def test_symlink_escape_rejected(self):
        tmp = Path(tempfile.mkdtemp(prefix="trust-"))
        try:
            trusted = tmp / "trusted"
            trusted.mkdir()
            outside = tmp / "outside"
            outside.mkdir()
            target = outside / "evil"
            target.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            target.chmod(0o755)
            link = trusted / "tool"
            link.symlink_to(target)
            prefixes = validate_trusted_owner_writable_prefixes([str(trusted) + "/"])
            from cyberops_foundation.execution.integrity import (
                IntegrityError,
                inspect_file,
            )

            with self.assertRaises(IntegrityError):
                inspect_file(
                    str(link),
                    require_executable=True,
                    allow_owner_writable=True,
                    trusted_owner_writable_prefixes=prefixes,
                )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_relative_prefix_rejected(self):
        with self.assertRaises(TrustConfigError):
            normalize_trusted_prefix("relative/path")

    def test_symlinked_trusted_prefix_canonicalized(self):
        tmp = Path(tempfile.mkdtemp(prefix="trust-pref-"))
        try:
            real = tmp / "realdir"
            real.mkdir()
            link = tmp / "linkdir"
            link.symlink_to(real)
            out = validate_trusted_owner_writable_prefixes([str(link) + "/"])
            self.assertTrue(out[0].endswith("/"))
            self.assertIn(os.path.realpath(real), out[0])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_realpath_is_trusted_prefix_match(self):
        prefs = validate_trusted_owner_writable_prefixes(["/opt/homebrew/"])
        self.assertTrue(realpath_is_trusted("/opt/homebrew/bin/nmap", prefs))
        self.assertFalse(realpath_is_trusted("/usr/bin/nmap", prefs))


class TestRateLimits(S1ACase):
    def test_rps_enforced(self):
        cfg = load_scope_dict(
            _scope(
                rate_limits={"requests_per_second": 1, "max_concurrency": 2},
                config_version=2,
            )
        )
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)
        self.exec_cfg.max_active_per_engagement = 2
        router = ExecutionRouter(self.store, self.exec_cfg)
        # Freeze wall clock so both reservations land in the same RPS bucket.
        with mock.patch(
            "time.time", return_value=1_700_000_000.0
        ):
            r1 = router.submit(self._intent("rps-1"))
            self.assertEqual(r1["overall_result"], "recorded_success")
            r2 = router.submit(self._intent("rps-2"))
        self.assertEqual(r2["overall_result"], "refused")
        self.assertEqual(r2["refusal_reason"], "rate_limited")

    def test_scope_concurrency_caps_ceiling(self):
        # Start a long-running job in a thread, then second request must busy-out.
        slow = self.tmp / "slow"
        _write_stub(
            slow,
            "#!/usr/bin/env python3\nimport time\ntime.sleep(2)\nprint('done')\n",
        )
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(slow)))
        cfg = load_scope_dict(
            _scope(rate_limits={"max_concurrency": 1}, config_version=3)
        )
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)
        router = ExecutionRouter(self.store, self.exec_cfg)
        box: dict = {}

        def run():
            box["r"] = router.submit(self._intent("conc-1", timeout_seconds=10))

        t = threading.Thread(target=run)
        t.start()
        time.sleep(0.4)
        r2 = router.submit(self._intent("conc-2"))
        self.assertEqual(r2["overall_result"], "refused")
        self.assertEqual(r2["refusal_reason"], "engagement_busy")
        t.join(timeout=15)
        self.assertEqual(box["r"]["overall_result"], "recorded_success")


def _minimal_job_row(store: FoundationStore, *, eid: str, req_id: str, state: str = "spawn_reserved") -> dict:
    from cyberops_foundation.schema import utc_now

    now = utc_now().isoformat()
    row = {
        "execution_id": eid,
        "engagement_id": "eng_s1a",
        "client_request_id": req_id,
        "state": state,
        "process_status": "not_started",
        "capture_status": "pending",
        "artifact_status": "not_required",
        "evidence_status": "not_required",
        "audit_status": "pending",
        "overall_result": "pending",
        "tool_id": "nmap",
        "adapter_id": "nmap_host",
        "adapter_version": "1",
        "tool_version_resolved": "sha256:dead",
        "executable_abs_path": "/tmp/x",
        "executable_realpath": "/tmp/x",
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
        "python_abs": sys.executable,
        "python_realpath": sys.executable,
        "python_identity": "0" * 64,
        "supervisor_module": "cyberops_foundation.execution.supervisor",
        "supervisor_import_path": "/tmp/sup.py",
        "supervisor_content_sha256": "1" * 64,
        "process_marker": eid,
        "supervisor_run_token": "tok",
        "spool_path_rel": f"spool/execution/{eid}",
        "created_at": now,
        "updated_at": now,
    }
    return row


class TestCancellation(S1ACase):
    def test_cancel_before_spawn_reserved(self):
        from cyberops_foundation.schema import new_id

        eid = new_id("exec")
        row = _minimal_job_row(self.store, eid=eid, req_id="cancel-res")
        status, _ = self.store._execution_reserve_or_busy(row, max_active_per_engagement=1)
        self.assertEqual(status, "reserved")
        out = self.router.cancel(eid)
        self.assertEqual(out["cancel_status"], "cancelled")
        got = self.store._execution_get(eid)
        self.assertEqual(got["state"], "cancelled")
        self.assertEqual(got["overall_result"], "cancelled")

    def test_cancel_during_execution(self):
        slow = self.tmp / "cancel-slow"
        _write_stub(
            slow,
            "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\nprint('late')\n",
        )
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(slow)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        box: dict = {}

        def run():
            box["r"] = router.submit(self._intent("cancel-run", timeout_seconds=60))

        t = threading.Thread(target=run)
        t.start()
        # Wait until the child has actually started (post SPAWN_PERMIT).
        deadline = time.time() + 15
        eid = None
        child_seen = False
        while time.time() < deadline:
            with router._live_lock:
                if router._live:
                    eid = next(iter(router._live))
                    spool_live = router._live[eid]["spool"]
                    if (spool_live / "child.json").is_file():
                        child_seen = True
                        break
            time.sleep(0.05)
        self.assertIsNotNone(eid)
        self.assertTrue(child_seen, "child process never started before cancel")
        cancel_out = router.cancel(eid)
        self.assertEqual(cancel_out["cancel_status"], "requested")
        t.join(timeout=30)
        result = box["r"]
        self.assertEqual(result["overall_result"], "cancelled")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        rj = json.loads((spool / "result.json").read_text(encoding="utf-8"))
        self.assertTrue(rj.get("cancelled"))

    def test_cancel_wrong_id(self):
        with self.assertRaises(ExecutionError):
            self.router.cancel("exec_does_not_exist")

    def test_cancel_after_exit(self):
        result = self.router.submit(self._intent("cancel-done"))
        self.assertEqual(result["overall_result"], "recorded_success")
        out = self.router.cancel(result["execution_id"])
        self.assertEqual(out["cancel_status"], "already_terminal")

    def test_duplicate_cancel(self):
        slow = self.tmp / "dup-cancel"
        _write_stub(
            slow,
            "#!/usr/bin/env python3\nimport time\ntime.sleep(20)\n",
        )
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(slow)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        box: dict = {}

        def run():
            box["r"] = router.submit(self._intent("dup-c", timeout_seconds=60))

        t = threading.Thread(target=run)
        t.start()
        deadline = time.time() + 10
        eid = None
        while time.time() < deadline:
            with router._live_lock:
                if router._live:
                    eid = next(iter(router._live))
                    break
            time.sleep(0.05)
        self.assertIsNotNone(eid)
        c1 = router.cancel(eid)
        c2 = router.cancel(eid)
        self.assertEqual(c1["cancel_status"], "requested")
        self.assertIn(c2["cancel_status"], ("requested", "already_requested", "already_terminal"))
        # already_requested comes from store when still active
        if c2["cancel_status"] == "requested":
            # Second cancel may re-signal; store should say already_requested
            pass
        else:
            self.assertIn(c2["cancel_status"], ("already_requested", "already_terminal"))
        t.join(timeout=30)

    def test_cancel_kills_sigterm_ignoring_descendant(self):
        """
        Real process-group test (no mocks):
        - Direct child forks a same-pgid descendant that ignores SIGTERM and
          closes inherited stdout/stderr.
        - Parent waits until cancelled (so pipes stay open until SIGTERM).
        - After cancel, parent may exit while descendant remains; supervisor
          must escalate SIGKILL to the process group and clear the descendant.
        """
        stub = self.tmp / "pg-descendant-stub"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import os, signal, sys, time\n"
            "\n"
            "def _grandchild():\n"
            "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "    try:\n"
            "        sys.stdout.close()\n"
            "        sys.stderr.close()\n"
            "    except Exception:\n"
            "        pass\n"
            "    for fd in (1, 2):\n"
            "        try:\n"
            "            os.close(fd)\n"
            "        except Exception:\n"
            "            pass\n"
            "    with open('descendant.pid', 'w', encoding='utf-8') as f:\n"
            "        f.write(str(os.getpid()))\n"
            "        f.flush()\n"
            "        os.fsync(f.fileno())\n"
            "    while True:\n"
            "        time.sleep(0.2)\n"
            "\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    _grandchild()\n"
            "    os._exit(0)\n"
            "# Parent stays alive until SIGTERM from process-group cancel.\n"
            "while True:\n"
            "    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        self.exec_cfg.tool_executables["nmap"] = str(Path(os.path.realpath(stub)))
        router = ExecutionRouter(self.store, self.exec_cfg)
        box: dict = {}

        def run():
            box["r"] = router.submit(self._intent("cancel-desc", timeout_seconds=60))

        t = threading.Thread(target=run)
        t.start()
        deadline = time.time() + 20
        eid = None
        desc_pid = None
        spool_live = None
        while time.time() < deadline:
            with router._live_lock:
                if router._live:
                    eid = next(iter(router._live))
                    spool_live = router._live[eid]["spool"]
            if spool_live is not None:
                pid_file = spool_live / "work" / "descendant.pid"
                if pid_file.is_file():
                    raw = pid_file.read_text(encoding="utf-8").strip()
                    if raw.isdigit():
                        desc_pid = int(raw)
                        # Confirm descendant still alive before cancel.
                        try:
                            os.kill(desc_pid, 0)
                            break
                        except ProcessLookupError:
                            desc_pid = None
            time.sleep(0.05)
        self.assertIsNotNone(eid)
        self.assertIsNotNone(desc_pid, "descendant never started")
        cancel_out = router.cancel(eid)
        self.assertEqual(cancel_out["cancel_status"], "requested")
        t.join(timeout=30)
        result = box["r"]
        self.assertEqual(result["overall_result"], "cancelled")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        rj = json.loads((spool / "result.json").read_text(encoding="utf-8"))
        self.assertTrue(rj.get("cancelled"))
        self.assertTrue(rj.get("process_group_cleared"))
        # Descendant must be gone after SIGKILL escalation.
        with self.assertRaises(ProcessLookupError):
            os.kill(desc_pid, 0)


class TestRealReadyMismatch(S1ACase):
    def test_controlled_bad_ready_supervisor(self):
        self.exec_cfg.supervisor_module = (
            "cyberops_foundation.execution.test_hooks.bad_ready"
        )
        router = ExecutionRouter(self.store, self.exec_cfg)
        result = router.submit(self._intent("bad-ready-real"))
        self.assertEqual(result["overall_result"], "failed")
        self.assertEqual(result["error_summary"], "ready_mismatch")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        self.assertFalse((spool / "child.json").exists())


class TestSpoolRetention(S1ACase):
    def _force_finalized_past(self, eid: str, days: int = 30) -> None:
        past = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()

        def set_past(conn):
            conn.execute(
                "UPDATE execution_jobs SET finalized_at=? WHERE execution_id=?",
                (past, eid),
            )

        self.store._execution_txn(set_past)

    def test_ttl_cleanup_skips_indeterminate_and_active(self):
        result = self.router.submit(self._intent("ttl-ok"))
        eid = result["execution_id"]
        spool = self.tmp / "spool" / "execution" / eid
        self.assertTrue(spool.is_dir())
        self._force_finalized_past(eid, 30)
        cleaned = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertTrue(any(c["execution_id"] == eid for c in cleaned))
        self.assertFalse(spool.exists())

        from cyberops_foundation.schema import new_id

        eid_i = new_id("exec")
        past = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
        row = _minimal_job_row(
            self.store, eid=eid_i, req_id="ttl-ind", state="indeterminate"
        )
        row["overall_result"] = "indeterminate"
        row["finalized_at"] = past

        def ins(conn):
            keys = list(row.keys())
            conn.execute(
                f"INSERT INTO execution_jobs({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})",
                tuple(row[k] for k in keys),
            )

        self.store._execution_txn(ins)
        spool_i = self.tmp / "spool" / "execution" / eid_i
        spool_i.mkdir(parents=True)
        (spool_i / "keep.txt").write_text("retain", encoding="utf-8")
        cleaned2 = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertFalse(any(c["execution_id"] == eid_i for c in cleaned2))
        self.assertTrue(spool_i.exists())

    def test_ttl_rejects_traversal_absolute_symlink_and_cross_execution(self):
        from cyberops_foundation.execution.spool import (
            SpoolPathError,
            resolve_confined_spool_dir,
        )
        from cyberops_foundation.schema import new_id

        result = self.router.submit(self._intent("ttl-confine"))
        eid = result["execution_id"]
        spool = self.tmp / "spool" / "execution" / eid
        self.assertTrue(spool.is_dir())
        self._force_finalized_past(eid, 30)

        # Unit confinement checks.
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(self.tmp, eid, "../execution/" + eid)
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(self.tmp, eid, "/tmp/evil")
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(
                self.tmp, eid, f"spool/execution/{eid}/../{eid}"
            )

        other = new_id("exec")
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(
                self.tmp, eid, f"spool/execution/{other}"
            )

        # Symlink escape: replace execution dir with symlink outside spool root.
        outside = self.tmp / "outside_target"
        outside.mkdir()
        (outside / "secret.txt").write_text("nope", encoding="utf-8")
        # Move real spool aside and link.
        real_spool = spool.rename(self.tmp / "real_spool_aside")
        spool.symlink_to(outside)
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(self.tmp, eid, f"spool/execution/{eid}")

        # Poisoned DB path must not delete outside or spool root.
        def poison(conn):
            conn.execute(
                "UPDATE execution_jobs SET spool_path_rel=? WHERE execution_id=?",
                ("../outside_target", eid),
            )

        self.store._execution_txn(poison)
        spool_root = self.tmp / "spool" / "execution"
        parent_before = list(self.tmp.iterdir())
        cleaned = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertFalse(any(c["execution_id"] == eid for c in cleaned))
        self.assertTrue(outside.exists())
        self.assertTrue((outside / "secret.txt").exists())
        self.assertTrue(spool_root.exists())
        # Store root still present.
        self.assertTrue(self.tmp.exists())

        # Restore a valid confined spool and prove cleanup still works.
        if spool.exists() or spool.is_symlink():
            spool.unlink()
        real_spool.rename(spool)

        def fix_rel(conn):
            conn.execute(
                "UPDATE execution_jobs SET spool_path_rel=? WHERE execution_id=?",
                (f"spool/execution/{eid}", eid),
            )

        self.store._execution_txn(fix_rel)
        cleaned_ok = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertTrue(any(c["execution_id"] == eid for c in cleaned_ok))
        self.assertFalse(spool.exists())
        self.assertTrue(spool_root.exists())
        _ = parent_before  # lint quiet: fixture retained for assertion context

    def test_ttl_cleanup_retry_after_partial_failure(self):
        result = self.router.submit(self._intent("ttl-retry"))
        eid = result["execution_id"]
        spool = self.tmp / "spool" / "execution" / eid
        self._force_finalized_past(eid, 30)
        # Simulate interrupted cleanup marker left behind.
        (spool / ".cleanup_in_progress").write_text("partial", encoding="utf-8")
        (spool / "leftover.txt").write_text("x", encoding="utf-8")
        cleaned = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertTrue(any(c["execution_id"] == eid for c in cleaned))
        self.assertFalse(spool.exists())
        # Second pass is idempotent (already gone).
        cleaned2 = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertTrue(any(c["execution_id"] == eid for c in cleaned2))

    def test_ttl_never_deletes_spool_root_or_parent(self):
        from cyberops_foundation.execution.spool import (
            SpoolPathError,
            resolve_confined_spool_dir,
        )
        from cyberops_foundation.schema import new_id

        eid = new_id("exec")
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(self.tmp, eid, "spool/execution")
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(self.tmp, eid, "spool")
        with self.assertRaises(SpoolPathError):
            resolve_confined_spool_dir(self.tmp, eid, ".")
        spool_root = self.tmp / "spool" / "execution"
        spool_root.mkdir(parents=True, exist_ok=True)
        # Even with a finalized row pointing at the parent, cleanup must refuse.
        past = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
        row = _minimal_job_row(self.store, eid=eid, req_id="ttl-root")
        row["state"] = "recorded_success"
        row["overall_result"] = "recorded_success"
        row["finalized_at"] = past
        row["spool_path_rel"] = "spool/execution"

        def ins(conn):
            keys = list(row.keys())
            conn.execute(
                f"INSERT INTO execution_jobs({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})",
                tuple(row[k] for k in keys),
            )

        self.store._execution_txn(ins)
        cleaned = self.router.cleanup_spools(now=datetime.now(timezone.utc))
        self.assertFalse(any(c["execution_id"] == eid for c in cleaned))
        self.assertTrue(spool_root.exists())
        self.assertTrue(self.tmp.exists())


class TestAuthzRevocation(S1ACase):
    def test_denied_final_authz_no_child(self):
        # Patch evaluate_and_record so first ALLOW, second DENY.
        from cyberops_foundation.scope_schema import (
            PolicyDecision,
            PolicyDecisionType,
        )

        calls = {"n": 0}
        real = self.store.evaluate_and_record

        def gated(config, req):
            calls["n"] += 1
            if calls["n"] == 1:
                return real(config, req)
            return PolicyDecision(
                decision=PolicyDecisionType.DENY,
                reason_code="test_revoked",
                engagement_id=config.engagement_id,
                config_version=config.config_version,
                config_hash=config.config_hash,
                policy_method=req.policy_method,
                http_method=req.http_method,
                evaluation_time=req.evaluation_time,
                decision_id="dec_test_deny",
            )

        with mock.patch.object(self.store, "evaluate_and_record", side_effect=gated):
            result = self.router.submit(self._intent("authz-revoke"))
        self.assertEqual(result["overall_result"], "refused")
        self.assertEqual(result["refusal_reason"], "test_revoked")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        self.assertFalse((spool / "child.json").exists())


class TestIdempotency(S1ACase):
    def test_same_request_id_returns_existing(self):
        r1 = self.router.submit(self._intent("idem-1"))
        r2 = self.router.submit(self._intent("idem-1"))
        self.assertEqual(r1["execution_id"], r2["execution_id"])
        self.assertEqual(r2["state"], "recorded_success")

    def test_concurrent_same_request_id(self):
        results = []

        def go():
            results.append(self.router.submit(self._intent("idem-conc")))

        threads = [threading.Thread(target=go) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        eids = {r["execution_id"] for r in results if r.get("execution_id")}
        self.assertEqual(len(eids), 1)


class TestEvidenceVaultResiduals(S1ACase):
    def test_retained_path_after_close_documented_behavior(self):
        from cyberops_foundation.schema import EvidenceKind
        from cyberops_foundation.scope_exceptions import StoreClosedError

        vault = self.store.vault
        assert vault is not None
        root = vault.root
        self.store.close()
        # Path attributes remain readable (accepted residual under same-process honesty).
        self.assertTrue(str(root))
        with self.assertRaises(StoreClosedError):
            vault.store_bytes(
                b"x", kind=EvidenceKind.RAW_TOOL_OUTPUT, source_tool="test"
            )


if __name__ == "__main__":
    unittest.main()
