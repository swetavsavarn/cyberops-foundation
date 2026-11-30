"""S1-E Kali SSH integration tests — offline only (fake ssh stub, 0 real network)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import textwrap
import unittest
from pathlib import Path

from cyberops_foundation.execution.intent import ExecutionIntent
from cyberops_foundation.execution.kali import (
    KaliConfigError,
    KaliExecutionCoordinator,
    KaliSshConfig,
    KaliSshTransport,
    KaliTransportError,
    NmapKaliAdapter,
)
from cyberops_foundation.results import ResultsEngine
from cyberops_foundation.schema import FindingStatus
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.scope_schema import TargetRef
from cyberops_foundation.store import FoundationStore

# Minimal nmap XML (S1-C compatible) for stub retrieval / ingest.
_MIN_NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -p 22 10.0.0.5" start="1700000000" version="7.94" xmloutputversion="1.05">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.0" method="probed" conf="10"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" method="probed" conf="10"/>
        <script id="http-vuln-cve2017-1001000" output="VULNERABLE: Sample">
          <table key="CVE-2017-1001000">
            <elem key="state">VULNERABLE</elem>
          </table>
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
        "engagement_id": "eng_s1e",
        "config_version": 1,
        "name": "s1e-kali",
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


def _write_ssh_stub(path: Path, *, call_log: Path, fixture_xml: Path) -> None:
    """Local OpenSSH stand-in: 0 network; simulates allowlisted remote nmap + cat/rm/cancel."""
    script = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import json, os, re, shutil, sys, time
        from pathlib import Path

        CALL_LOG = Path({str(call_log)!r})
        FIXTURE = Path({str(fixture_xml)!r})
        SLEEP = float(os.environ.get("CYBEROPS_SSH_STUB_SLEEP", "0") or "0")
        OVERSIZE = int(os.environ.get("CYBEROPS_SSH_STUB_OVERSIZE", "0") or "0")

        argv = sys.argv[1:]
        if "--" in argv:
            remote = argv[argv.index("--") + 1]
        else:
            remote = argv[-1] if argv else ""

        with CALL_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps({{"argv": argv, "remote": remote}}) + "\\n")

        joined = " ".join(argv)
        if "StrictHostKeyChecking=no" in joined or "accept-new" in joined.lower():
            print("REFUSED host key disable", file=sys.stderr)
            sys.exit(99)

        def extract_after(prefix):
            m = re.search(re.escape(prefix) + r"\\s+'([^']+)'", remote)
            if m:
                return m.group(1)
            m = re.search(re.escape(prefix) + r'\\s+"([^"]+)"', remote)
            if m:
                return m.group(1)
            m = re.search(re.escape(prefix) + r"\\s+(\\S+)", remote)
            return m.group(1) if m else None

        if "--version" in remote and "/usr/bin/nmap" in remote and "exec " not in remote:
            print("Nmap version 7.94 (https://nmap.org)")
            sys.exit(0)

        if "exec /usr/bin/nmap" in remote:
            wd = extract_after("mkdir -p --") or extract_after("cd --")
            if not wd:
                print("no workdir", file=sys.stderr)
                sys.exit(2)
            p = Path(wd)
            p.mkdir(parents=True, exist_ok=True)
            os.chmod(p, 0o700)
            (p / "cyberops.pid").write_text(str(os.getpid()) + "\\n", encoding="utf-8")
            if SLEEP > 0:
                time.sleep(SLEEP)
            xml = p / "nmap.xml"
            if OVERSIZE > 0:
                xml.write_bytes(b"X" * OVERSIZE)
            else:
                xml.write_bytes(FIXTURE.read_bytes())
            sys.exit(0)

        if remote.startswith("cat --") or remote.startswith("cat "):
            target = extract_after("cat --") or extract_after("cat")
            sys.stdout.buffer.write(Path(target).read_bytes())
            sys.exit(0)

        if "kill -TERM" in remote or remote.strip().startswith("rm -rf"):
            wd = extract_after("rm -rf --") or extract_after("rm -rf")
            if wd:
                shutil.rmtree(wd, ignore_errors=True)
            (CALL_LOG.parent / "cancel.marker").write_text("cancelled\\n", encoding="utf-8")
            sys.exit(0)

        print("unhandled remote command", remote[:200], file=sys.stderr)
        sys.exit(3)
        """
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def _make_identity_and_known_hosts(tmp: Path) -> tuple[Path, Path]:
    identity = tmp / "id_ed25519"
    identity.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----\n")
    os.chmod(identity, 0o600)
    known = tmp / "known_hosts"
    known.write_text("192.168.64.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForOfflineTests\n")
    os.chmod(known, 0o644)
    return identity, known


class KaliConfigUnit(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1e-cfg-"))
        self.identity, self.known = _make_identity_and_known_hosts(self.tmp)
        self.ssh_stub = self.tmp / "ssh"
        self.ssh_stub.write_text("#!/bin/sh\nexit 0\n")
        self.ssh_stub.chmod(0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _cfg(self, **over) -> KaliSshConfig:
        base = dict(
            host="192.168.64.2",
            user="kali",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known),
            ssh_executable=str(self.ssh_stub),
            remote_work_base=str(self.tmp / "remote-work"),
        )
        base.update(over)
        return KaliSshConfig(**base)

    def test_rejects_unsafe_host_proxycommand(self):
        with self.assertRaises(KaliConfigError):
            self._cfg(host="-oProxyCommand=evil").validate()

    def test_rejects_host_with_shell_meta(self):
        for bad in ("host;id", "host`id`", "host$(id)", "host with space"):
            with self.assertRaises(KaliConfigError):
                self._cfg(host=bad).validate()

    def test_rejects_bad_user(self):
        for bad in ("Root", "kali;x", "", "a" * 40, "9kali"):
            with self.assertRaises(KaliConfigError):
                self._cfg(user=bad).validate()

    def test_rejects_missing_identity_and_known_hosts(self):
        with self.assertRaises(KaliConfigError):
            self._cfg(identity_file=str(self.tmp / "missing")).validate()
        with self.assertRaises(KaliConfigError):
            self._cfg(known_hosts_file=str(self.tmp / "missing_kh")).validate()

    def test_rejects_insecure_identity_perms(self):
        os.chmod(self.identity, 0o644)
        with self.assertRaises(KaliConfigError) as ctx:
            self._cfg().validate()
        self.assertIn("identity_file", str(ctx.exception))

    def test_rejects_non_absolute_remote_binary(self):
        with self.assertRaises(KaliConfigError):
            self._cfg(allowed_remote_binaries=("nmap",)).validate()

    def test_base_ssh_argv_enforces_hardening(self):
        argv = self._cfg().base_ssh_argv()
        joined = " ".join(argv)
        self.assertIn("BatchMode=yes", joined)
        self.assertIn("StrictHostKeyChecking=yes", joined)
        self.assertIn("IdentitiesOnly=yes", joined)
        self.assertNotIn("StrictHostKeyChecking=no", joined)
        self.assertNotIn("accept-new", joined.lower())
        self.assertIn("PasswordAuthentication=no", joined)
        self.assertEqual(argv[0], str(self.ssh_stub))
        self.assertIn("-i", argv)
        self.assertIn(str(self.identity), argv)


class AllowlistAndTransportUnit(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1e-tr-"))
        self.identity, self.known = _make_identity_and_known_hosts(self.tmp)
        self.call_log = self.tmp / "ssh_calls.jsonl"
        self.fixture = self.tmp / "fixture.xml"
        self.fixture.write_bytes(_MIN_NMAP_XML)
        self.ssh_stub = self.tmp / "ssh"
        _write_ssh_stub(self.ssh_stub, call_log=self.call_log, fixture_xml=self.fixture)
        self.remote_base = self.tmp / "remote-work"
        self.remote_base.mkdir()
        self.cfg = KaliSshConfig(
            host="192.168.64.2",
            user="kali",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known),
            ssh_executable=str(self.ssh_stub),
            remote_work_base=str(self.remote_base),
            max_artifact_bytes=1024 * 1024,
        )
        self.transport = KaliSshTransport(self.cfg)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_rejects_non_allowlisted_remote_binary(self):
        for bad in ("/bin/sh", "/usr/bin/id", "/bin/bash"):
            with self.assertRaises(KaliTransportError) as ctx:
                self.transport.build_remote_command(
                    [bad, "-c", "id"],
                    remote_workdir=str(self.remote_base / "exec_ok"),
                    pid_file=str(self.remote_base / "exec_ok" / "cyberops.pid"),
                )
            self.assertIn("not allowlisted", str(ctx.exception))

    def test_rejects_bad_execution_id(self):
        for bad in ("../escape", "a/b", "", "x" * 65, "has space"):
            with self.assertRaises(KaliTransportError):
                self.transport.remote_workdir_for(bad)

    def test_build_remote_command_quotes_and_allowlists(self):
        wd = str(self.remote_base / "exec_abc")
        cmd = self.transport.build_remote_command(
            ["/usr/bin/nmap", "-sT", "-p", "80", "10.0.0.5"],
            remote_workdir=wd,
            pid_file=f"{wd}/cyberops.pid",
        )
        self.assertIn("chmod 700", cmd)
        self.assertIn("/usr/bin/nmap", cmd)
        self.assertIn("exec", cmd)


class NmapKaliAdapterUnit(unittest.TestCase):
    def setUp(self):
        self.adapter = NmapKaliAdapter()
        self.assertEqual(self.adapter.tool_id, "nmap_kali")
        self.assertEqual(self.adapter.adapter_version, "1.0.0")

    def _intent(self, args, policy_method="passive_recon", **target_kw) -> ExecutionIntent:
        defaults = dict(hostname=None, ip="10.0.0.5", url=None, transport="non_http")
        defaults.update(target_kw)
        return ExecutionIntent(
            engagement_id="eng_s1e",
            client_request_id="x",
            tool_id="nmap_kali",
            policy_method=policy_method,
            target=TargetRef(**defaults),
            args=args,
        )

    def test_passive_recon_rejects_active_st(self):
        with self.assertRaises(ValueError) as ctx:
            self.adapter.validate(
                self._intent(
                    {"scan_type": "-sT", "ports": "80", "skip_discovery": True},
                    policy_method="passive_recon",
                )
            )
        self.assertIn("passive_recon", str(ctx.exception))

    def test_active_web_scanning_rejects_exploit_scripts(self):
        with self.assertRaises(ValueError) as ctx:
            self.adapter.validate(
                self._intent(
                    {
                        "scan_type": "-sT",
                        "ports": "80",
                        "scripts": ["exploit"],
                        "skip_discovery": True,
                    },
                    policy_method="active_web_scanning",
                )
            )
        self.assertIn("exploitation", str(ctx.exception))

    def test_ipv6_emits_dash6(self):
        built = self.adapter.build(
            self._intent({"scan_type": "-sn"}, ip="2001:db8::1")
        )
        self.assertIn("-6", built.argv)
        self.assertEqual(built.argv[0], "/usr/bin/nmap")
        self.assertEqual(built.args_canonical["execution_target"], "kali_ssh")
        self.assertTrue(built.args_canonical["ipv6"])

    def test_safe_nse_wildcards_under_active_policy(self):
        built = self.adapter.build(
            self._intent(
                {
                    "scan_type": "-sT",
                    "ports": "80,443",
                    "scripts": ["http-*", "ssl-*"],
                    "skip_discovery": True,
                },
                policy_method="active_web_scanning",
            )
        )
        joined = " ".join(built.argv)
        self.assertIn("http-*", joined)
        self.assertIn("ssl-*", joined)
        self.assertEqual(built.args_canonical["execution_target"], "kali_ssh")


class GovernedKaliE2E(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1e-e2e-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        cfg = load_scope_dict(_scope())
        cid = self.store.save_scope_draft(cfg)
        self.store.activate_scope_config(cid)

        self.identity, self.known = _make_identity_and_known_hosts(self.tmp)
        self.call_log = self.tmp / "ssh_calls.jsonl"
        self.fixture = self.tmp / "fixture.xml"
        self.fixture.write_bytes(_MIN_NMAP_XML)
        self.ssh_stub = self.tmp / "ssh"
        _write_ssh_stub(self.ssh_stub, call_log=self.call_log, fixture_xml=self.fixture)
        self.remote_base = self.tmp / "remote-work"
        self.remote_base.mkdir()

        self.kali_cfg = KaliSshConfig(
            host="192.168.64.2",
            user="kali",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known),
            ssh_executable=str(self.ssh_stub),
            remote_work_base=str(self.remote_base),
            max_artifact_bytes=50 * 1024,
            connect_timeout_seconds=5,
        )
        self.coord = KaliExecutionCoordinator(self.store, self.kali_cfg)
        # Ensure clean env for sleep/oversize
        os.environ.pop("CYBEROPS_SSH_STUB_SLEEP", None)
        os.environ.pop("CYBEROPS_SSH_STUB_OVERSIZE", None)

    def tearDown(self):
        os.environ.pop("CYBEROPS_SSH_STUB_SLEEP", None)
        os.environ.pop("CYBEROPS_SSH_STUB_OVERSIZE", None)
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _ssh_call_count(self) -> int:
        if not self.call_log.is_file():
            return 0
        return sum(1 for _ in self.call_log.read_text(encoding="utf-8").splitlines() if _.strip())

    def _audit_types(self) -> list[str]:
        rows = self.store._conn.execute(
            "SELECT event_type FROM audit_events ORDER BY ts, rowid"
        ).fetchall()
        return [r["event_type"] for r in rows]

    def _intent(
        self,
        *,
        ip: str = "10.0.0.5",
        policy_method: str = "active_web_scanning",
        timeout_seconds: int = 30,
        args: dict | None = None,
    ) -> ExecutionIntent:
        return ExecutionIntent(
            engagement_id="eng_s1e",
            client_request_id="kali-e2e",
            tool_id="nmap_kali",
            policy_method=policy_method,
            target=TargetRef(ip=ip, transport="non_http"),
            args=args
            or {
                "scan_type": "-sT",
                "ports": "22,443",
                "skip_discovery": True,
                "output_mode": "xml_file",
            },
            timeout_seconds=timeout_seconds,
        )

    def test_out_of_scope_refused_zero_ssh(self):
        result = self.coord.submit(self._intent(ip="8.8.8.8"))
        self.assertEqual(result.overall_result, "refused")
        self.assertEqual(self._ssh_call_count(), 0)
        self.assertIn("kali_exec_refused", self._audit_types())

    def test_authorized_scan_fetch_cleanup_and_ingest(self):
        result = self.coord.submit(self._intent(), execution_id="exec_s1e_ok")
        self.assertEqual(result.overall_result, "recorded_success")
        self.assertIsNotNone(result.transport)
        self.assertTrue(result.transport.xml_fetched)
        self.assertGreater(self._ssh_call_count(), 0)

        local_xml = Path(result.local_xml_path)
        self.assertTrue(local_xml.is_file())
        self.assertEqual(local_xml.name, "nmap.xml")
        # Confined under spool work/
        self.assertIn("spool/execution/exec_s1e_ok/work", str(local_xml))
        self.assertIn(b"<nmaprun", local_xml.read_bytes())

        # Remote workdir cleaned up
        remote_wd = self.remote_base / "exec_s1e_ok"
        self.assertFalse(remote_wd.exists())

        # S1-C ingest
        engine = ResultsEngine()
        ingested = engine.ingest_nmap_xml(
            self.store,
            execution_id="exec_s1e_ok",
            xml_path=local_xml,
            engagement_id="eng_s1e",
        )
        self.assertGreater(len(ingested.findings), 0)
        for f in ingested.findings:
            self.assertIn(f.status, (FindingStatus.OBSERVED, FindingStatus.SUSPECTED))

        types = self._audit_types()
        self.assertIn("kali_exec_started", types)
        self.assertIn("kali_exec_finished", types)
        # Audit must not leak private key path
        rows = self.store._conn.execute(
            "SELECT details_json FROM audit_events WHERE event_type='kali_exec_started'"
        ).fetchall()
        for r in rows:
            self.assertNotIn(str(self.identity), r["details_json"])
            self.assertNotIn("BEGIN OPENSSH", r["details_json"])

    def test_oversized_artifact_rejected(self):
        os.environ["CYBEROPS_SSH_STUB_OVERSIZE"] = "200000"
        small = KaliSshConfig(
            host="192.168.64.2",
            user="kali",
            identity_file=str(self.identity),
            known_hosts_file=str(self.known),
            ssh_executable=str(self.ssh_stub),
            remote_work_base=str(self.remote_base),
            max_artifact_bytes=1024,
        )
        coord = KaliExecutionCoordinator(self.store, small)
        result = coord.submit(self._intent(), execution_id="exec_s1e_big")
        self.assertEqual(result.overall_result, "failed")
        self.assertIn("max_artifact_bytes", (result.details or {}).get("error", ""))
        # No local xml committed
        work_xml = self.tmp / "spool" / "execution" / "exec_s1e_big" / "work" / "nmap.xml"
        self.assertFalse(work_xml.exists())

    def test_timeout_triggers_cancel_and_cleanup(self):
        os.environ["CYBEROPS_SSH_STUB_SLEEP"] = "5"
        result = self.coord.submit(
            self._intent(timeout_seconds=1),
            execution_id="exec_s1e_to",
        )
        self.assertEqual(result.overall_result, "cancelled")
        self.assertTrue(result.transport and result.transport.timed_out)
        self.assertFalse((self.remote_base / "exec_s1e_to").exists())
        types = self._audit_types()
        self.assertIn("kali_exec_cancelled", types)
        self.assertTrue((self.tmp / "cancel.marker").is_file() or "kali_exec_cancelled" in types)

    def test_manual_cancel_remote(self):
        # Seed a fake remote workdir + pid as if a scan were running
        wd = self.remote_base / "exec_s1e_cancel"
        wd.mkdir()
        (wd / "cyberops.pid").write_text("12345\n")
        (wd / "nmap.xml").write_bytes(b"<nmaprun/>")
        out = self.coord.cancel("exec_s1e_cancel")
        self.assertTrue(out.get("cancelled"))
        self.assertFalse(wd.exists())
        self.assertIn("kali_exec_cancelled", self._audit_types())


if __name__ == "__main__":
    unittest.main()
