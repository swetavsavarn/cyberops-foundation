"""S1-B Nmap engine tests (no live network scans)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from cyberops_foundation.execution.adapters.nmap_host import NmapHostAdapter
from cyberops_foundation.execution.adapters.nmap_schema import (
    NMAP_PROFILES,
    NmapSchemaError,
    assert_policy_method_allows_risk_tier,
    parse_nmap_args,
)
from cyberops_foundation.execution.redact import SecretArgumentError
from cyberops_foundation.execution.digest import invocation_digest
from cyberops_foundation.execution.intent import (
    CaptureLimits,
    EvidenceRequirements,
    ExecutionConfig,
    ExecutionIntent,
)
from cyberops_foundation.execution.router import ExecutionRouter
from cyberops_foundation.execution.trust import validate_trusted_owner_writable_prefixes
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.scope_schema import TargetRef
from cyberops_foundation.store import FoundationStore


def _scope(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_s1b",
        "config_version": 1,
        "name": "s1b-nmap",
        "targets": {
            "domains": ["localhost"],
            "ipv4": ["127.0.0.0/8", "10.0.0.0/8"],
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
        "/Users/swetavsavarn/hexstrike-ai/",
    ]
    for parent in real_py.parents:
        trusted.append(str(parent) + "/")
        if parent.name in ("Cellar", "Frameworks", "hexstrike-ai", "Users"):
            break
    return validate_trusted_owner_writable_prefixes(trusted)


class SchemaUnit(unittest.TestCase):
    def test_all_scan_types_build(self):
        for st in (
            "-sn",
            "-sT",
            "-sS",
            "-sA",
            "-sW",
            "-sM",
            "-sF",
            "-sN",
            "-sX",
            "-sU",
        ):
            args = {"scan_type": st, "skip_discovery": True, "ports": "80"}
            if st == "-sn":
                args = {"scan_type": "-sn"}
            cfg = parse_nmap_args(args, target="127.0.0.1", ipv6=False)
            self.assertIn(st, cfg.scan_types)
            argv = cfg.build_argv("/bin/nmap")
            self.assertEqual(argv[0], "/bin/nmap")
            self.assertEqual(argv[-1], "127.0.0.1")

    def test_tcp_plus_udp(self):
        cfg = parse_nmap_args(
            {
                "scan_types": ["-sT", "-sU"],
                "top_ports": 10,
                "skip_discovery": True,
            },
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(cfg.scan_types, ("-sT", "-sU"))
        argv = cfg.build_argv("/bin/nmap")
        self.assertIn("-sT", argv)
        self.assertIn("-sU", argv)

    def test_incompatible_tcp_types_rejected(self):
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_types": ["-sT", "-sS"], "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )

    def test_sn_with_ports_rejected(self):
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sn", "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )

    def test_discovery_probes_and_ports(self):
        cfg = parse_nmap_args(
            {
                "scan_type": "-sn",
                "discovery_probes": ["-PE", "-PS22,80", "-PU53"],
            },
            target="127.0.0.1",
            ipv6=False,
        )
        argv = cfg.build_argv("/bin/nmap")
        self.assertIn("-PE", argv)
        self.assertIn("-PS22,80", argv)

    def test_service_os_nse_timing_evasion(self):
        cfg = parse_nmap_args(
            {
                "scan_type": "-sS",
                "ports": "1-100",
                "skip_discovery": True,
                "service_version": True,
                "version_intensity": 5,
                "os_detection": True,
                "osscan_guess": True,
                "default_scripts": True,
                "scripts": ["http-title", "ssl-cert", "vuln"],
                "script_args": {"http.useragent": "CyberOps"},
                "timing_template": "T3",
                "max_retries": 2,
                "host_timeout": "30s",
                "min_rate": 10,
                "max_rate": 100,
                "min_parallelism": 1,
                "max_parallelism": 8,
                "scan_delay": "10ms",
                "defeat_rst_ratelimit": True,
                "fragment_packets": True,
                "source_port": 53,
                "data_length": 16,
                "reason": True,
                "open_only": True,
                "verbosity": 2,
                "dns_resolution": "never",
                "output_mode": "xml_file",
            },
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(cfg.risk_tier, "active_intrusive")
        self.assertTrue(cfg.requires_privileges)
        argv = cfg.build_argv("/usr/bin/nmap")
        self.assertIn("-oX", argv)
        self.assertIn("nmap.xml", argv)
        self.assertIn("-vv", argv)
        self.assertIn("-n", argv)
        self.assertIn("-f", argv)
        self.assertIn("--script-args", argv)

    def test_profiles_deterministic(self):
        for name in NMAP_PROFILES:
            a = parse_nmap_args({"profile": name}, target="10.0.0.1", ipv6=False)
            b = parse_nmap_args({"profile": name}, target="10.0.0.1", ipv6=False)
            self.assertEqual(a.args_canonical(), b.args_canonical())
            self.assertEqual(
                a.build_argv("/bin/nmap"), b.build_argv("/bin/nmap")
            )
            self.assertEqual(
                invocation_digest({"nmap": a.args_canonical()}),
                invocation_digest({"nmap": b.args_canonical()}),
            )

    def test_output_modes(self):
        sn = parse_nmap_args({"scan_type": "-sn"}, target="127.0.0.1", ipv6=False)
        self.assertEqual(sn.output_mode, "normal")
        self.assertNotIn("-oX", sn.build_argv("/bin/nmap"))

        xf = parse_nmap_args(
            {"scan_type": "-sT", "ports": "80", "skip_discovery": True},
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(xf.output_mode, "xml_file")
        self.assertEqual(
            xf.build_argv("/bin/nmap")[
                xf.build_argv("/bin/nmap").index("-oX") : xf.build_argv("/bin/nmap").index("-oX")
                + 2
            ],
            ["-oX", "nmap.xml"],
        )

        xs = parse_nmap_args(
            {
                "scan_type": "-sT",
                "ports": "80",
                "skip_discovery": True,
                "output_mode": "xml_stdout",
            },
            target="127.0.0.1",
            ipv6=False,
        )
        argv = xs.build_argv("/bin/nmap")
        self.assertEqual(argv[argv.index("-oX") : argv.index("-oX") + 2], ["-oX", "-"])

    def test_security_negatives(self):
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sn", "additional_args": "-oN /tmp/x"},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sn", "evil_flag": True},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sT", "scripts": ["../../evil.nse"], "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sT", "scripts": ["/tmp/x.nse"], "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {
                    "scan_type": "-sT",
                    "ports": "80",
                    "script_args": {"x": "a,b=c"},
                    "scripts": ["safe"],
                },
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sT", "timing_template": "T9", "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sT", "version_intensity": 99, "service_version": True, "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {"scan_type": "-sT", "fast_scan": True, "ports": "80"},
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args({"scan_type": "-sn"}, target="-oN", ipv6=False)

    def test_exploit_risk_tier(self):
        cfg = parse_nmap_args(
            {
                "scan_type": "-sT",
                "ports": "80",
                "scripts": ["exploit"],
                "skip_discovery": True,
            },
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(cfg.risk_tier, "exploitation")

    def test_nse_wildcard_accept_and_reject(self):
        cfg = parse_nmap_args(
            {
                "scan_type": "-sT",
                "ports": "80",
                "scripts": ["http-*", "ssl-*", "smb-*"],
                "skip_discovery": True,
            },
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(cfg.risk_tier, "active_safe")
        argv = cfg.build_argv("/bin/nmap")
        script_idx = argv.index("--script")
        self.assertIn("http-*", argv[script_idx + 1])
        self.assertIn("ssl-*", argv[script_idx + 1])

        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {
                    "scan_type": "-sT",
                    "ports": "80",
                    "scripts": ["*"],
                    "skip_discovery": True,
                },
                target="127.0.0.1",
                ipv6=False,
            )
        with self.assertRaises(NmapSchemaError):
            parse_nmap_args(
                {
                    "scan_type": "-sT",
                    "ports": "80",
                    "scripts": ["../http-*"],
                    "skip_discovery": True,
                },
                target="127.0.0.1",
                ipv6=False,
            )

    def test_nse_wildcard_risk_classification(self):
        exploit_cfg = parse_nmap_args(
            {
                "scan_type": "-sT",
                "ports": "80",
                "scripts": ["exploit*"],
                "skip_discovery": True,
            },
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(exploit_cfg.risk_tier, "exploitation")
        dos_cfg = parse_nmap_args(
            {
                "scan_type": "-sT",
                "ports": "80",
                "scripts": ["dos*"],
                "skip_discovery": True,
            },
            target="127.0.0.1",
            ipv6=False,
        )
        self.assertEqual(dos_cfg.risk_tier, "exploitation")
        for wild in ("vuln*", "brute*", "intrusive*"):
            cfg = parse_nmap_args(
                {
                    "scan_type": "-sT",
                    "ports": "80",
                    "scripts": [wild],
                    "skip_discovery": True,
                },
                target="127.0.0.1",
                ipv6=False,
            )
            self.assertEqual(cfg.risk_tier, "active_intrusive", wild)

    def test_policy_method_vs_risk_tier_helper(self):
        with self.assertRaises(NmapSchemaError):
            assert_policy_method_allows_risk_tier("passive_recon", "active_safe")
        with self.assertRaises(NmapSchemaError):
            assert_policy_method_allows_risk_tier("active_web_scanning", "exploitation")
        assert_policy_method_allows_risk_tier("exploitation", "exploitation")
        assert_policy_method_allows_risk_tier("passive_recon", "passive")
        assert_policy_method_allows_risk_tier("active_web_scanning", "active_safe")


class AdapterUnit(unittest.TestCase):
    def setUp(self):
        self.adapter = NmapHostAdapter()
        self.assertEqual(self.adapter.adapter_version, "2.0.0")

    def _intent(self, args, policy_method: str = "passive_recon", **target_kw) -> ExecutionIntent:
        defaults = dict(
            hostname=None,
            ip="127.0.0.1",
            url=None,
            transport="non_http",
        )
        defaults.update(target_kw)
        return ExecutionIntent(
            engagement_id="eng_s1b",
            client_request_id="x",
            tool_id="nmap",
            policy_method=policy_method,
            target=TargetRef(**defaults),
            args=args,
        )

    def test_ipv6_emits_dash6(self):
        built = self.adapter.build(
            self._intent({"scan_type": "-sn"}, ip="2001:db8::1"),
            "/bin/nmap",
        )
        self.assertIn("-6", built.argv)
        self.assertEqual(built.argv[-1], "2001:db8::1")
        self.assertTrue(built.args_canonical["ipv6"])

    def test_cidr_target(self):
        built = self.adapter.build(
            self._intent({"profile": "host_discovery"}, ip="10.0.0.0/24"),
            "/bin/nmap",
        )
        self.assertEqual(built.argv[-1], "10.0.0.0/24")

    def test_legacy_sn_argv(self):
        built = self.adapter.build(
            self._intent({"scan_type": "-sn"}),
            "/opt/homebrew/bin/nmap",
        )
        self.assertEqual(
            built.argv, ["/opt/homebrew/bin/nmap", "-sn", "127.0.0.1"]
        )

    def test_reject_flag_injection_target(self):
        with self.assertRaises(Exception):
            self.adapter.validate(
                self._intent({"scan_type": "-sn"}, ip="-oN")
            )

    def test_reject_active_scans_under_passive_recon(self):
        for args in (
            {"scan_type": "-sT", "ports": "80", "skip_discovery": True},
            {"scan_type": "-sS", "ports": "80", "skip_discovery": True},
            {
                "scan_type": "-sT",
                "ports": "80",
                "skip_discovery": True,
                "service_version": True,
            },
        ):
            with self.assertRaises(ValueError) as ctx:
                self.adapter.validate(self._intent(args, policy_method="passive_recon"))
            self.assertIn("passive_recon", str(ctx.exception))

    def test_reject_exploit_scripts_under_weak_policy(self):
        args = {
            "scan_type": "-sT",
            "ports": "80",
            "scripts": ["exploit"],
            "skip_discovery": True,
        }
        for method in ("passive_recon", "active_web_scanning"):
            with self.assertRaises(ValueError) as ctx:
                self.adapter.validate(self._intent(args, policy_method=method))
            self.assertIn("exploitation", str(ctx.exception))

    def test_accept_safe_nse_wildcards_under_active_policy(self):
        built = self.adapter.build(
            self._intent(
                {
                    "scan_type": "-sT",
                    "ports": "80,443",
                    "scripts": ["http-*", "ssl-*"],
                    "skip_discovery": True,
                },
                policy_method="active_web_scanning",
            ),
            "/bin/nmap",
        )
        joined = " ".join(built.argv)
        self.assertIn("http-*", joined)
        self.assertIn("ssl-*", joined)

    def test_reject_bare_and_path_wildcards(self):
        for scripts in (["*"], ["../http-*"]):
            with self.assertRaises(ValueError):
                self.adapter.validate(
                    self._intent(
                        {
                            "scan_type": "-sT",
                            "ports": "80",
                            "scripts": scripts,
                            "skip_discovery": True,
                        },
                        policy_method="active_web_scanning",
                    )
                )

    def test_reject_secrets_in_script_args(self):
        with self.assertRaises(SecretArgumentError):
            self.adapter.validate(
                self._intent(
                    {
                        "scan_type": "-sT",
                        "ports": "80",
                        "scripts": ["http-title"],
                        "script_args": {"password": "secret"},
                        "skip_discovery": True,
                    },
                    policy_method="active_web_scanning",
                )
            )


class RouterXmlArtifact(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="s1b-"))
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
            "        Path(out).write_text('<nmaprun/>', encoding='utf-8')\n"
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

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_xml_file_written_in_work_dir(self):
        intent = ExecutionIntent(
            engagement_id="eng_s1b",
            client_request_id="xml-1",
            tool_id="nmap",
            policy_method="active_web_scanning",
            target=TargetRef(ip="127.0.0.1", transport="non_http"),
            args={
                "scan_type": "-sT",
                "ports": "80",
                "skip_discovery": True,
                "output_mode": "xml_file",
            },
            timeout_seconds=30,
            capture=CaptureLimits(),
            evidence=EvidenceRequirements(store_evidence=False),
        )
        result = self.router.submit(intent)
        self.assertEqual(result["overall_result"], "recorded_success")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        xml_path = spool / "work" / "nmap.xml"
        self.assertTrue(xml_path.is_file())
        self.assertIn("nmaprun", xml_path.read_text(encoding="utf-8"))
        out = (spool / "stdout.part").read_text(encoding="utf-8")
        self.assertIn("-oX", out)
        self.assertIn("nmap.xml", out)

    def test_legacy_sn_still_succeeds(self):
        intent = ExecutionIntent(
            engagement_id="eng_s1b",
            client_request_id="sn-1",
            tool_id="nmap",
            policy_method="passive_recon",
            target=TargetRef(ip="127.0.0.1", transport="non_http"),
            args={"scan_type": "-sn"},
            timeout_seconds=30,
            capture=CaptureLimits(),
            evidence=EvidenceRequirements(store_evidence=False),
        )
        result = self.router.submit(intent)
        self.assertEqual(result["overall_result"], "recorded_success")
        spool = self.tmp / "spool" / "execution" / result["execution_id"]
        self.assertFalse((spool / "work" / "nmap.xml").exists())


if __name__ == "__main__":
    unittest.main()
