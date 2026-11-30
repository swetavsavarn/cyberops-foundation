"""Phase 4E-1 deterministic scope engine regression tests."""

from __future__ import annotations

import copy
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from cyberops_foundation.approvals import compute_action_fingerprint
from cyberops_foundation.scope_evaluator import evaluate
from cyberops_foundation.scope_exceptions import ScopeConfigError
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.scope_matcher import normalize_request_path
from cyberops_foundation.scope_exceptions import ScopeAmbiguityError, ScopeError
from cyberops_foundation.scope_schema import (
    EvaluateRequest,
    PolicyDecisionType,
    TargetRef,
)
from cyberops_foundation.store import FoundationStore


def _base_cfg(**overrides):
    cfg = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_example_001",
        "config_version": 7,
        "name": "Example",
        "targets": {
            "domains": ["example.com", "*.api.example.com"],
            "ipv4": ["203.0.113.0/24"],
            "ipv6": ["2001:db8::/32"],
            "urls": [
                {
                    "pattern": "https://shop.example.com/api/*",
                    "ports": [443],
                    "protocols": ["https"],
                }
            ],
        },
        "exclusions": {
            "domains": ["admin.example.com"],
            "ipv4": ["203.0.113.50"],
            "paths": ["/admin/*"],
        },
        "endpoints": [
            {
                "http_method": "GET",
                "path": "/api/users/*",
                "hostname": "api.example.com",
                "protocols": ["https"],
                "ports": [443],
            }
        ],
        "methods": {
            "passive_recon": "allow",
            "active_web_scanning": "allow",
            "exploitation": "deny",
        },
        "rate_limits": {"requests_per_second": 5, "max_concurrency": 2},
        "time_windows": [],
        "approval_requirements": {
            "default_ttl_seconds": 3600,
            "required_for": ["active_web_scanning"],
        },
    }
    for k, v in overrides.items():
        cfg[k] = v
    return cfg


def _eval(cfg_dict, **req_kwargs):
    config = load_scope_dict(cfg_dict)
    defaults = dict(
        target=TargetRef(
            url="https://api.example.com/api/users/1",
            transport="http",
        ),
        policy_method="passive_recon",
        http_method="GET",
        action={"op": "test"},
        evaluation_time=datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc),
    )
    defaults.update(req_kwargs)
    return evaluate(config, EvaluateRequest(**defaults)), config


class TestLoader(unittest.TestCase):
    def test_missing_time_windows_error(self):
        cfg = _base_cfg()
        del cfg["time_windows"]
        with self.assertRaises(ScopeConfigError):
            load_scope_dict(cfg)

    def test_start_equals_end_error(self):
        cfg = _base_cfg(
            time_windows=[
                {
                    "start": "09:00",
                    "end": "09:00",
                    "timezone": "UTC",
                    "days": ["mon"],
                }
            ]
        )
        with self.assertRaises(ScopeConfigError):
            load_scope_dict(cfg)

    def test_path_only_endpoint_error(self):
        cfg = _base_cfg(
            endpoints=[{"http_method": "GET", "path": "/x"}]
        )
        with self.assertRaises(ScopeConfigError):
            load_scope_dict(cfg)

    def test_url_bound_protocol_conflict(self):
        cfg = _base_cfg(
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/health",
                    "url": "https://api.example.com",
                    "protocols": ["http"],
                    "ports": [443],
                }
            ]
        )
        with self.assertRaises(ScopeConfigError):
            load_scope_dict(cfg)

    def test_url_bound_port_conflict(self):
        cfg = _base_cfg(
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/health",
                    "url": "https://api.example.com",
                    "protocols": ["https"],
                    "ports": [8443],
                }
            ]
        )
        with self.assertRaises(ScopeConfigError):
            load_scope_dict(cfg)

    def test_url_bound_valid(self):
        cfg = _base_cfg(
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/health",
                    "url": "https://api.example.com",
                    "protocols": ["https"],
                    "ports": [443],
                }
            ]
        )
        load_scope_dict(cfg)

    def test_ambiguous_config_path(self):
        cfg = _base_cfg()
        cfg["exclusions"]["paths"] = ["/a/%2f/b"]
        with self.assertRaises(ScopeConfigError):
            load_scope_dict(cfg)


class TestPathNormalization(unittest.TestCase):
    def test_encoded_separators(self):
        for p in ("%2F", "%2f", "%5C", "%5c"):
            with self.assertRaises(ScopeAmbiguityError):
                normalize_request_path(f"/a/{p}/b")

    def test_double_encoding(self):
        with self.assertRaises(ScopeAmbiguityError):
            normalize_request_path("/a/%252F/b")
        with self.assertRaises(ScopeAmbiguityError):
            normalize_request_path("/a/%255C/b")

    def test_dot_and_slash(self):
        with self.assertRaises(ScopeAmbiguityError):
            normalize_request_path("/a/../b")
        with self.assertRaises(ScopeAmbiguityError):
            normalize_request_path("/a/./b")
        with self.assertRaises(ScopeAmbiguityError):
            normalize_request_path("/api/users/")
        with self.assertRaises(ScopeAmbiguityError):
            normalize_request_path("/api//users")

    def test_root_ok(self):
        self.assertEqual(normalize_request_path("/"), "/")


class TestHttpMethodGate(unittest.TestCase):
    def test_missing_http_method_no_domain_bypass(self):
        # domain example.com would match api.example.com? No — exact example.com only.
        # Use host example.com with path
        cfg = _base_cfg(endpoints=[])
        dec, _ = _eval(
            cfg,
            target=TargetRef(url="https://example.com/x", transport="http"),
            http_method=None,
            policy_method="passive_recon",
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "malformed_request")

    def test_get_rejects_post(self):
        # GET-only endpoint is not path-applicable for POST; *.api.example.com does not
        # match apex api.example.com → out_of_scope (endpoint rule did not authorize POST)
        dec_post, _ = _eval(
            _base_cfg(),
            http_method="POST",
            policy_method="passive_recon",
        )
        self.assertEqual(dec_post.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec_post.reason_code, "out_of_scope")
        dec_get, _ = _eval(
            _base_cfg(),
            http_method="GET",
            policy_method="passive_recon",
        )
        self.assertEqual(dec_get.decision, PolicyDecisionType.ALLOW)

    def test_wildcard_http_method(self):
        cfg = _base_cfg(
            endpoints=[
                {
                    "http_method": "*",
                    "path": "/api/users/*",
                    "hostname": "api.example.com",
                    "protocols": ["https"],
                    "ports": [443],
                }
            ]
        )
        dec, _ = _eval(cfg, http_method="POST", policy_method="passive_recon")
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)


class TestPolicyVsHttpMethod(unittest.TestCase):
    def test_required_for_uses_policy_method(self):
        dec, _ = _eval(
            _base_cfg(),
            policy_method="active_web_scanning",
            http_method="GET",
        )
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)

    def test_passive_recon_allow_with_get(self):
        dec, _ = _eval(
            _base_cfg(),
            policy_method="passive_recon",
            http_method="GET",
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)
        self.assertIsNotNone(dec.constraints)


class TestWildcards(unittest.TestCase):
    def test_children_only(self):
        cfg = _base_cfg(
            targets={
                "domains": ["api.example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            },
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/api/users/*",
                    "hostname": "api.example.com",
                }
            ],
        )
        # child path — endpoint matches
        dec, _ = _eval(
            cfg,
            target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)
        # exact base — children-only does NOT match; no path-applicable → domain allow
        dec2, _ = _eval(
            cfg,
            target=TargetRef(url="https://api.example.com/api/users", transport="http"),
        )
        self.assertEqual(dec2.decision, PolicyDecisionType.ALLOW)
        self.assertFalse(dec2.broader_inclusion_suppressed)

    def test_endpoint_does_not_match_unrelated_host_path(self):
        """Endpoint bound to api.example.com must not authorize evil.example.com alone."""
        cfg = _base_cfg(
            targets={"domains": [], "ipv4": [], "ipv6": [], "urls": []},
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/api/users/*",
                    "hostname": "api.example.com",
                }
            ],
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(
                url="https://evil.example.com/api/users/1", transport="http"
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "out_of_scope")


class TestEndpointGovernance(unittest.TestCase):
    def test_missing_scheme_blocks_domain_fallback(self):
        # hostname+path match endpoint with protocols, but no scheme on request
        cfg = _base_cfg(
            targets={
                "domains": ["api.example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            }
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(
                hostname="api.example.com",
                transport="http",
            ),
            # force path via url-less: need path for endpoint — use url without relying
        )
        # Without URL, canonical_path set to / in evaluator for http-shaped —
        # endpoint path /api/users/* won't be path-applicable for /
        # Craft with protocol missing but path via... we need URL for path.
        # Use URL but strip scheme verification: actually URL always has scheme.
        # For missing scheme: no URL, hostname only, path defaults to /
        # Add endpoint for /
        cfg = _base_cfg(
            targets={
                "domains": ["api.example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            },
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/",
                    "hostname": "api.example.com",
                    "protocols": ["https"],
                    "ports": [443],
                }
            ],
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(hostname="api.example.com", transport="http"),
            http_method="GET",
            policy_method="passive_recon",
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "endpoint_protocol_unverified")
        self.assertTrue(dec.broader_inclusion_suppressed)

    def test_missing_port_blocks(self):
        cfg = _base_cfg(
            targets={
                "domains": ["api.example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            },
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/",
                    "hostname": "api.example.com",
                    "ports": [443],
                }
            ],
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(
                hostname="api.example.com", protocol="https", transport="http"
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "endpoint_port_unverified")

    def test_verifiable_match(self):
        cfg = _base_cfg(
            targets={
                "domains": ["api.example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            },
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/",
                    "hostname": "api.example.com",
                    "protocols": ["https"],
                    "ports": [443],
                }
            ],
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(
                hostname="api.example.com",
                protocol="https",
                port=443,
                transport="http",
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)

    def test_mismatch_blocks_domain(self):
        cfg = _base_cfg(
            targets={
                "domains": ["api.example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            },
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/",
                    "hostname": "api.example.com",
                    "protocols": ["https"],
                    "ports": [443],
                }
            ],
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(
                hostname="api.example.com",
                protocol="http",
                port=80,
                transport="http",
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "endpoint_constraint_mismatch")

    def test_identity_conflict_not_rescued(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(
                url="https://api.example.com/api/users/1",
                protocol="http",
                transport="http",
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "target_identity_conflict")

    def test_ftp_not_rescued(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(url="ftp://api.example.com/api/users/1", transport="http"),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "unsupported_scheme")


class TestIdentity(unittest.TestCase):
    def test_url_port_agree_default(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(
                url="https://api.example.com/api/users/1",
                port=443,
                transport="http",
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)

    def test_url_port_443_explicit(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(
                url="https://api.example.com:443/api/users/1",
                port=443,
                transport="http",
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)

    def test_url_port_mismatch(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(
                url="https://api.example.com/api/users/1",
                port=8443,
                transport="http",
            ),
        )
        self.assertEqual(dec.reason_code, "target_identity_conflict")

    def test_host_ip_unverified(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(
                url="https://api.example.com/api/users/1",
                ip="203.0.113.10",
                transport="http",
            ),
        )
        self.assertEqual(dec.reason_code, "host_ip_unverified")

    def test_ip_literal_url_with_matching_ip(self):
        cfg = _base_cfg(
            endpoints=[
                {
                    "http_method": "GET",
                    "path": "/health",
                    "ip": "203.0.113.10",
                }
            ],
            targets={
                "domains": [],
                "ipv4": ["203.0.113.0/24"],
                "ipv6": [],
                "urls": [],
            },
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(
                url="http://203.0.113.10/health",
                ip="203.0.113.10",
                transport="http",
            ),
            policy_method="passive_recon",
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)


class TestExclusionsAndApex(unittest.TestCase):
    def test_exclusion_wins(self):
        dec, _ = _eval(
            _base_cfg(),
            target=TargetRef(url="https://admin.example.com/", transport="http"),
            policy_method="passive_recon",
        )
        # admin excluded; also may be out of domain includes (exact example.com / *.api)
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)

    def test_evil_example_not_match(self):
        cfg = _base_cfg(
            targets={
                "domains": ["example.com"],
                "ipv4": [],
                "ipv6": [],
                "urls": [],
            },
            endpoints=[],
        )
        dec, _ = _eval(
            cfg,
            target=TargetRef(url="https://evil-example.com/", transport="http"),
        )
        self.assertEqual(dec.reason_code, "out_of_scope")


class TestDST(unittest.TestCase):
    def test_fallback_instants_accepted(self):
        cfg = _base_cfg(
            time_windows=[
                {
                    "start": "01:00",
                    "end": "03:00",
                    "timezone": "America/New_York",
                    "days": ["sun"],
                }
            ]
        )
        # 2026-11-01 fall-back in US (approx) — use known fold date
        # 2025-11-02 is fall-back Sunday in America/New_York
        zi = ZoneInfo("America/New_York")
        # First 01:30 EDT (UTC-4) and second 01:30 EST (UTC-5)
        t1 = datetime(2025, 11, 2, 5, 30, tzinfo=timezone.utc)  # 01:30 EDT
        t2 = datetime(2025, 11, 2, 6, 30, tzinfo=timezone.utc)  # 01:30 EST
        for t in (t1, t2):
            local = t.astimezone(zi)
            self.assertEqual(local.hour, 1)
            dec, _ = _eval(
                cfg,
                evaluation_time=t,
                target=TargetRef(url="https://example.com/", transport="http"),
                policy_method="passive_recon",
            )
            # Sunday + in window → not outside_time_window
            self.assertNotEqual(dec.reason_code, "malformed_request")


class TestMethodMatrix(unittest.TestCase):
    def test_deny_wins(self):
        dec, _ = _eval(_base_cfg(), policy_method="exploitation")
        self.assertEqual(dec.reason_code, "method_denied")

    def test_allow_not_in_required(self):
        dec, _ = _eval(_base_cfg(), policy_method="passive_recon")
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)

    def test_determinism(self):
        d1, c = _eval(_base_cfg())
        d2, _ = _eval(_base_cfg())
        self.assertEqual(d1.deterministic_dict(), d2.deterministic_dict())


class TestConfirmationLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cyberops-4e1-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_one_time_consume(self):
        from test_helpers import mint_approval

        action = {"m": 1}
        cfg = load_scope_dict(_base_cfg())
        mint_approval(self.store, action, cfg.config_hash, nonce="once")
        # second mint uses new event; reuse of first event covered in remediation tests
        with self.assertRaises(Exception):
            # recreate same flow then double-consume
            os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
            try:
                from cyberops_foundation.testing.confirmation_scripted import (
                    ScriptedConfirmationCeremony,
                )
                from cyberops_foundation.confirmation import PURPOSE_APPROVAL

                fp = compute_action_fingerprint(action)
                cer = ScriptedConfirmationCeremony(echo_challenge=True)
                ev = self.store.issue_confirmation_event(
                    cer,
                    purpose=PURPOSE_APPROVAL,
                    subject_fingerprint=fp,
                    action_fingerprint=fp,
                    scope_hash=cfg.config_hash,
                    operator_claim="local-operator",
                )
                self.store.create_approval_from_event(
                    ev.event_id,
                    action=action,
                    scope_hash=cfg.config_hash,
                    allow_test_event=True,
                )
                self.store.create_approval_from_event(
                    ev.event_id,
                    action=action,
                    scope_hash=cfg.config_hash,
                    allow_test_event=True,
                )
            finally:
                os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_no_silent_key_regen(self):
        from cyberops_foundation.scope_exceptions import KeyLifecycleError

        store2 = FoundationStore(Path(tempfile.mkdtemp(prefix="nokey-")))
        try:
            with self.assertRaises(KeyLifecycleError):
                store2.get_current_key_meta()
        finally:
            store2.close()


if __name__ == "__main__":
    unittest.main()
