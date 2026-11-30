"""Critical remediation regression tests (Phase 4E-1)."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from zoneinfo import ZoneInfo

from cyberops_foundation.approvals import (
    ApprovalError,
    ApprovalGrant,
    ApprovalRecord,
    VerifiedApproval,
    compute_action_fingerprint,
)
import cyberops_foundation as cyberops_pkg
import cyberops_foundation.approvals as approvals_mod
import cyberops_foundation.confirmation as confirmation_mod
from cyberops_foundation.confirmation import (
    PURPOSE_APPROVAL,
    PURPOSE_FINDING,
    ConfirmationEvent,
    InteractiveConfirmationCeremony,
    validate_human_operator_claim,
)
from cyberops_foundation.schema import FindingStatus, create_finding, utc_now
from cyberops_foundation.scope_evaluator import evaluate
from cyberops_foundation.scope_exceptions import (
    ConfirmationError,
    KeyLifecycleError,
    ScopeConfigError,
    StoreClosedError,
    StoreOwnershipError,
)
from cyberops_foundation.scope_loader import load_scope_dict
from cyberops_foundation.scope_matcher import normalize_config_path_pattern, path_matches
from cyberops_foundation.scope_schema import (
    EvaluateRequest,
    PathPattern,
    PolicyDecisionType,
    TargetRef,
    WildcardMode,
)
from cyberops_foundation.store import FoundationStore

from test_helpers import mint_approval, mint_finding_confirm_event


def _cfg(**over):
    base = {
        "schema_version": "1.0.0",
        "engagement_id": "eng_r",
        "config_version": 1,
        "name": "r",
        "targets": {
            "domains": ["api.example.com", "example.com"],
            "ipv4": ["203.0.113.0/24"],
            "ipv6": [],
            "urls": [
                {
                    "pattern": "https://shop.example.com/api/*",
                    "ports": [443],
                    "protocols": ["https"],
                }
            ],
        },
        "exclusions": {"domains": [], "ipv4": [], "ipv6": [], "paths": []},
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
        "rate_limits": {},
        "time_windows": [],
        "approval_requirements": {"required_for": ["active_web_scanning"]},
    }
    base.update(over)
    return base


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rem-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()

    def tearDown(self):
        os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestCryptoApprovalVerification(StoreCase):
    def test_valid_signed_approval_accepted(self):
        action = {"op": 1}
        sh = "1" * 64
        rec = mint_approval(self.store, action, sh)
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        et = datetime(2026, 1, 1, tzinfo=timezone.utc)
        grant = self.store.create_approval_grant(
            rec.approval_id, action=action, scope_hash=sh, evaluation_time=et
        )
        self.assertIsInstance(grant, ApprovalGrant)
        # create_approval_grant must not return raw key material
        self.assertFalse(isinstance(grant, tuple))
        dec = self.store.evaluate_and_record(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=et,
                approval_id=rec.approval_id,
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)
        self.assertEqual(dec.reason_code, "in_scope_approved")

    def test_raw_approval_record_cannot_bypass(self):
        action = {"op": 1}
        sh = "2" * 64
        rec = mint_approval(self.store, action, sh)
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
                approval=rec,
            ),
        )
        self.assertEqual(dec.reason_code, "approval_unverified")
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)

    def test_forged_verified_approval_cannot_allow(self):
        action = {"op": 1}
        sh = "2a" * 32
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        forged = VerifiedApproval(
            approval_id="apr_forged",
            action_fingerprint=compute_action_fingerprint(action),
            scope_hash=sh,
            key_id="kms_x",
            verified_at_iso=utc_now().isoformat(),
        )
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
                verified_approval=forged,
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        self.assertEqual(dec.reason_code, "approval_unverified")

    def test_caller_mac_key_and_self_sealed_grant_cannot_allow(self):
        """Critical bypass regression: public evaluate must not trust caller MAC keys."""
        import inspect

        sig = inspect.signature(evaluate)
        self.assertNotIn("approval_mac_key", sig.parameters)

        action = {"op": "bypass"}
        sh = "2c" * 32
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        et = datetime(2026, 1, 1, tzinfo=timezone.utc)
        fp = compute_action_fingerprint(action)
        # Self-built grant (no DB approval) + pretend caller key would have worked before
        fake_grant = ApprovalGrant(
            approval_id="apr_none",
            action_fingerprint=fp,
            scope_hash=sh,
            key_id="kms_attacker",
            evaluation_time_iso=et.isoformat(),
            approval_expires_at_iso=None,
            mac="ab" * 32,
        )
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=et,
                approval_grant=fake_grant,
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        self.assertIn(dec.reason_code, ("approval_unverified", "approval_required"))
        # evaluate_and_record with fake id also fails closed (no persisted approval)
        dec2 = self.store.evaluate_and_record(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=et,
                approval_id="apr_none",
            ),
        )
        self.assertEqual(dec2.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        self.assertEqual(dec2.reason_code, "approval_unverified")

    def test_stale_grant_after_expiry_or_revocation(self):
        action = {"op": 1}
        sh = "2b" * 32
        rec = mint_approval(self.store, action, sh, ttl_seconds=60)
        et_ok = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.store.create_approval_grant(
            rec.approval_id, action=action, scope_hash=sh, evaluation_time=et_ok
        )
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        with self.assertRaises(ApprovalError):
            self.store.create_approval_grant(
                rec.approval_id,
                action=action,
                scope_hash=sh,
                evaluation_time=rec.expires_at + timedelta(seconds=5),
            )
        et_late = rec.expires_at + timedelta(seconds=5)
        dec = self.store.evaluate_and_record(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=et_late,
                approval_id=rec.approval_id,
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        self.assertEqual(dec.reason_code, "approval_unverified")
        self.store.revoke_approval(rec.approval_id)
        with self.assertRaises(ApprovalError):
            self.store.create_approval_grant(
                rec.approval_id, action=action, scope_hash=sh, evaluation_time=et_ok
            )
        dec_rev = self.store.evaluate_and_record(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=et_ok,
                approval_id=rec.approval_id,
            ),
        )
        self.assertEqual(dec_rev.reason_code, "approval_unverified")
        self.assertEqual(dec_rev.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)

    def test_forged_and_empty_signature_rejected(self):
        action = {"op": 1}
        sh = "3" * 64
        rec = mint_approval(self.store, action, sh)
        # tamper signature in DB
        bad = rec.to_dict()
        bad["signature"] = "0" * 64
        self.store._conn.execute(
            "UPDATE approvals SET payload_json=? WHERE approval_id=?",
            (json.dumps(bad), rec.approval_id),
        )
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash=sh)

        bad["signature"] = ""
        self.store._conn.execute(
            "UPDATE approvals SET payload_json=? WHERE approval_id=?",
            (json.dumps(bad), rec.approval_id),
        )
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash=sh)

    def test_tampered_fingerprint_and_scope_rejected(self):
        action = {"op": 1}
        sh = "4" * 64
        rec = mint_approval(self.store, action, sh)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action={"op": 2}, scope_hash=sh)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash="9" * 64)

    def test_expired_and_revoked_key_rejected(self):
        action = {"op": 1}
        sh = "5" * 64
        rec = mint_approval(self.store, action, sh, ttl_seconds=30)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(
                rec.approval_id,
                action=action,
                scope_hash=sh,
                now=rec.expires_at + timedelta(seconds=5),
            )
        self.store.revoke_key(rec.key_id)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash=sh)

    def test_unknown_key_id_rejected(self):
        action = {"op": 1}
        sh = "6" * 64
        rec = mint_approval(self.store, action, sh)
        d = rec.to_dict()
        d["key_id"] = "kms_does_not_exist"
        # resign with current key would fail verify; simulate unknown key_id without valid sig
        self.store._conn.execute(
            "UPDATE approvals SET payload_json=? WHERE approval_id=?",
            (json.dumps(d), rec.approval_id),
        )
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash=sh)


class TestConfirmationPurpose(StoreCase):
    def test_finding_confirm_one_time(self):
        f = create_finding(category="xss", title="t")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, "a" * 64)
        self.store.confirm_finding(
            f.finding_id, confirmation_event_id=ev.event_id, operator_identity="local-operator"
        )
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f.finding_id, confirmation_event_id=ev.event_id, operator_identity="local-operator"
            )
        f2 = create_finding(category="sqli", title="t2", asset="b", url="https://b/", parameter="i", location="q")
        self.store.upsert_finding(f2)
        self.store.transition_finding(f2.finding_id, FindingStatus.VALIDATED)
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f2.finding_id, confirmation_event_id=ev.event_id, operator_identity="local-operator"
            )

    def test_purpose_cross_use_rejected(self):
        action = {"op": 9}
        sh = "b" * 64
        # approval event cannot confirm finding
        rec = mint_approval(self.store, action, sh, nonce="apr-nonce")
        f = create_finding(category="xss", title="x")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        # get the consumed approval event id from record
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f.finding_id,
                confirmation_event_id=rec.confirmation_event_id,
                operator_identity="local-operator",
            )
        # finding event cannot create approval
        ev = mint_finding_confirm_event(self.store, f.finding_id, sh, nonce="find-n")
        with self.assertRaises((ConfirmationError, ApprovalError)):
            self.store.create_approval_from_event(
                ev.event_id, action=action, scope_hash=sh, allow_test_event=True
            )

    def test_expired_and_wrong_fingerprint(self):
        f = create_finding(category="xss", title="x")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            from cyberops_foundation.testing.confirmation_scripted import (
                ScriptedConfirmationCeremony,
            )
            from unittest.mock import patch

            subject = compute_action_fingerprint({"confirm_finding": f.finding_id})
            cer = ScriptedConfirmationCeremony(echo_challenge=True)
            ev = self.store.issue_confirmation_event(
                cer,
                purpose=PURPOSE_FINDING,
                subject_fingerprint=subject,
                action_fingerprint=subject,
                scope_hash="c" * 64,
                operator_claim="local-operator",
            )
            past = ev.expires_at + timedelta(seconds=5)
            with patch("cyberops_foundation.store.utc_now", return_value=past):
                with self.assertRaises(ConfirmationError):
                    self.store.confirm_finding(
                        f.finding_id,
                        confirmation_event_id=ev.event_id,
                        operator_identity="local-operator",
                    )
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

        ev3 = mint_finding_confirm_event(self.store, f.finding_id, "c" * 64, nonce="ok1")
        # wrong finding
        f2 = create_finding(category="a", title="y", asset="z", url="https://z/", parameter="p", location="q")
        self.store.upsert_finding(f2)
        self.store.transition_finding(f2.finding_id, FindingStatus.VALIDATED)
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f2.finding_id,
                confirmation_event_id=ev3.event_id,
                operator_identity="local-operator",
            )

    def test_rollback_consistency(self):
        f = create_finding(category="xss", title="x")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, "d" * 64, nonce="rb")
        # Force failure after consume attempt by closing connection mid-flight — simulate via bad status
        # Instead: confirm with wrong operator after pending — fails before consume
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f.finding_id,
                confirmation_event_id=ev.event_id,
                operator_identity="other-operator",
            )
        still = self.store.get_confirmation_event(ev.event_id)
        self.assertEqual(still.status, "pending")
        self.assertEqual(self.store.get_finding(f.finding_id).status, FindingStatus.VALIDATED)

    def test_concurrent_consume(self):
        f = create_finding(category="xss", title="x")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, "e" * 64, nonce="conc")
        errors = []

        def attempt():
            try:
                self.store.confirm_finding(
                    f.finding_id,
                    confirmation_event_id=ev.event_id,
                    operator_identity="local-operator",
                )
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=attempt)
        t2 = threading.Thread(target=attempt)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(self.store.get_finding(f.finding_id).status, FindingStatus.CONFIRMED)
        self.assertTrue(any(isinstance(e, ConfirmationError) for e in errors) or len(errors) == 1)


class TestCeremonyHardening(StoreCase):
    def test_direct_persist_ai_rejected(self):
        meta = self.store.get_current_key_meta()
        ev = ConfirmationEvent(
            event_id="cev_x",
            nonce_hash="n",
            action_fingerprint="a",
            scope_hash="s" * 64,
            operator_claim="ai",
            created_at=utc_now(),
            expires_at=utc_now() + timedelta(hours=1),
            key_id_at_issue=meta.key_id,
            status="pending",
            purpose=PURPOSE_APPROVAL,
            subject_fingerprint="a",
        )
        with self.assertRaises(ConfirmationError):
            self.store.save_confirmation_event(ev)

    def test_fabricated_human_event_cannot_persist_or_approve(self):
        action = {"op": "fab"}
        fp = compute_action_fingerprint(action)
        sh = "aa" * 32
        meta = self.store.get_current_key_meta()
        fabricated = ConfirmationEvent(
            event_id="cev_fabricated",
            nonce_hash="ab" * 32,
            action_fingerprint=fp,
            scope_hash=sh,
            operator_claim="local-operator",
            created_at=utc_now(),
            expires_at=utc_now() + timedelta(hours=1),
            key_id_at_issue=meta.key_id,
            status="pending",
            purpose=PURPOSE_APPROVAL,
            subject_fingerprint=fp,
            is_test_ceremony=False,
            issuance_mac="",
        )
        with self.assertRaises(ConfirmationError):
            self.store.save_confirmation_event(fabricated)
        with self.assertRaises(ConfirmationError):
            self.store.create_approval_from_event(
                "cev_fabricated", action=action, scope_hash=sh
            )

    def test_public_seal_confirmation_not_supported(self):
        self.assertFalse(
            hasattr(confirmation_mod, "seal_confirmation_event"),
            "seal_confirmation_event must not be a public production API",
        )
        self.assertFalse(
            hasattr(confirmation_mod, "_seal_confirmation_event"),
            "confirmation module must not export sealing helpers",
        )
        action = {"op": "seal-bypass"}
        fp = compute_action_fingerprint(action)
        meta = self.store.get_current_key_meta()
        fabricated = ConfirmationEvent(
            event_id="cev_seal_bypass",
            nonce_hash="ef" * 32,
            action_fingerprint=fp,
            scope_hash="ee" * 32,
            operator_claim="local-operator",
            created_at=utc_now(),
            expires_at=utc_now() + timedelta(hours=1),
            key_id_at_issue=meta.key_id,
            status="pending",
            purpose=PURPOSE_APPROVAL,
            subject_fingerprint=fp,
            issuance_mac="ff" * 32,
        )
        with self.assertRaises(ConfirmationError):
            self.store.save_confirmation_event(fabricated)

    def test_fabricated_event_cannot_confirm_finding(self):
        f = create_finding(category="xss", title="fab")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        subject = compute_action_fingerprint({"confirm_finding": f.finding_id})
        meta = self.store.get_current_key_meta()
        fabricated = ConfirmationEvent(
            event_id="cev_fab_find",
            nonce_hash="cd" * 32,
            action_fingerprint=subject,
            scope_hash="bb" * 32,
            operator_claim="local-operator",
            created_at=utc_now(),
            expires_at=utc_now() + timedelta(hours=1),
            key_id_at_issue=meta.key_id,
            status="pending",
            purpose=PURPOSE_FINDING,
            subject_fingerprint=subject,
            issuance_mac="00" * 32,
        )
        with self.assertRaises(ConfirmationError):
            self.store.save_confirmation_event(fabricated)
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f.finding_id,
                confirmation_event_id="cev_fab_find",
                operator_identity="local-operator",
            )

    def test_valid_ceremony_path_succeeds(self):
        action = {"op": "ok"}
        sh = "cc" * 32
        rec = mint_approval(self.store, action, sh, nonce="valid-cer")
        self.assertTrue(rec.approval_id.startswith("apr_"))
        f = create_finding(category="xss", title="ok")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, sh, nonce="valid-f")
        confirmed = self.store.confirm_finding(
            f.finding_id,
            confirmation_event_id=ev.event_id,
            operator_identity="local-operator",
        )
        self.assertEqual(confirmed.status, FindingStatus.CONFIRMED)

    def test_scripted_ai_rejected(self):
        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            from cyberops_foundation.testing.confirmation_scripted import (
                ScriptedConfirmationCeremony,
            )

            cer = ScriptedConfirmationCeremony(echo_challenge=True)
            with self.assertRaises(ConfirmationError):
                self.store.issue_confirmation_event(
                    cer,
                    purpose=PURPOSE_APPROVAL,
                    subject_fingerprint="a" * 64,
                    action_fingerprint="a" * 64,
                    scope_hash="s" * 64,
                    operator_claim="assistant",
                )
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_wrong_nonce_rejected(self):
        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            from cyberops_foundation.testing.confirmation_scripted import (
                ScriptedConfirmationCeremony,
            )

            cer = ScriptedConfirmationCeremony(typed_response="CONFIRMED:wrong")
            with self.assertRaises(ConfirmationError):
                self.store.issue_confirmation_event(
                    cer,
                    purpose=PURPOSE_APPROVAL,
                    subject_fingerprint="a" * 64,
                    action_fingerprint="a" * 64,
                    scope_hash="s" * 64,
                    operator_claim="local-operator",
                )
            # No pending event persisted on failed challenge
            rows = self.store._conn.execute(
                "SELECT COUNT(*) AS c FROM confirmation_events"
            ).fetchone()
            self.assertEqual(rows["c"], 0)
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_interactive_valid(self):
        validate_human_operator_claim("local-operator")
        # Store-owned challenge: interactive ceremony reads whatever store prompts
        out = StringIO()
        # First issue with scripted echo (interactive needs challenge known to type)
        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            from cyberops_foundation.testing.confirmation_scripted import (
                ScriptedConfirmationCeremony,
            )

            cer = ScriptedConfirmationCeremony(echo_challenge=True)
            ev = self.store.issue_confirmation_event(
                cer,
                purpose=PURPOSE_APPROVAL,
                subject_fingerprint="b" * 64,
                action_fingerprint="b" * 64,
                scope_hash="s" * 64,
                operator_claim="local-operator",
            )
            self.assertTrue(ev.issuance_mac)
            self.assertEqual(ev.status, "pending")
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

        # True interactive: capture challenge via custom ceremony wrapping streams
        class _CaptureThenRespond:
            is_test_ceremony = False

            def __init__(self):
                self._buf = StringIO()

            def prompt_confirmation(self, *, challenge, purpose, subject_fingerprint, action_fingerprint, operator_claim):
                # Simulate operator typing the exact challenge
                return challenge

        ev2 = self.store.issue_confirmation_event(
            _CaptureThenRespond(),
            purpose=PURPOSE_APPROVAL,
            subject_fingerprint="c" * 64,
            action_fingerprint="c" * 64,
            scope_hash="s" * 64,
            operator_claim="local-operator",
        )
        self.assertTrue(ev2.issuance_mac)
        self.assertFalse(ev2.is_test_ceremony)


class TestApprovalTxn(StoreCase):
    def test_failed_approval_does_not_consume(self):
        action = {"op": 1}
        sh = "f" * 64
        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            from cyberops_foundation.testing.confirmation_scripted import (
                ScriptedConfirmationCeremony,
            )

            fp = compute_action_fingerprint(action)
            cer = ScriptedConfirmationCeremony(echo_challenge=True)
            ev = self.store.issue_confirmation_event(
                cer,
                purpose=PURPOSE_APPROVAL,
                subject_fingerprint=fp,
                action_fingerprint=fp,
                scope_hash=sh,
                operator_claim="local-operator",
            )
            with self.assertRaises((ConfirmationError, ApprovalError)):
                self.store.create_approval_from_event(
                    ev.event_id,
                    action={"op": 2},
                    scope_hash=sh,
                    allow_test_event=True,
                )
            still = self.store.get_confirmation_event(ev.event_id)
            self.assertEqual(still.status, "pending")
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_mid_transaction_failure_rolls_back(self):
        f = create_finding(category="xss", title="rb2")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, "dd" * 32, nonce="midfail")
        real_update = self.store._update_finding_row

        def boom(finding):
            real_update(finding)
            raise RuntimeError("injected failure after finding update")

        self.store._update_finding_row = boom  # type: ignore[method-assign]
        try:
            with self.assertRaises(RuntimeError):
                self.store.confirm_finding(
                    f.finding_id,
                    confirmation_event_id=ev.event_id,
                    operator_identity="local-operator",
                )
        finally:
            self.store._update_finding_row = real_update  # type: ignore[method-assign]
        self.assertEqual(self.store.get_finding(f.finding_id).status, FindingStatus.VALIDATED)
        self.assertEqual(self.store.get_confirmation_event(ev.event_id).status, "pending")


class TestFindingLifecycleExtras(StoreCase):
    def test_no_silent_merge_closed(self):
        f = create_finding(category="xss", title="a", asset="a.com", url="https://a.com/x", parameter="q", location="query")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, "g" * 64, nonce="cl")
        self.store.confirm_finding(f.finding_id, confirmation_event_id=ev.event_id, operator_identity="local-operator")
        f2 = create_finding(category="xss", title="b", asset="a.com", url="https://a.com/x", parameter="q", location="query")
        with self.assertRaises(ValueError):
            self.store.upsert_finding(f2)

        # rejected path
        f3 = create_finding(category="info", title="r", asset="r.com", url="https://r.com/", parameter="p", location="q")
        self.store.upsert_finding(f3)
        self.store.transition_finding(f3.finding_id, FindingStatus.REJECTED)
        f4 = create_finding(category="info", title="r2", asset="r.com", url="https://r.com/", parameter="p", location="q")
        with self.assertRaises(ValueError):
            self.store.upsert_finding(f4)
        reopened = self.store.reopen_finding(f3.finding_id)
        self.assertEqual(reopened.status, FindingStatus.OBSERVED)


class TestGaps(StoreCase):
    def test_specificity_conflict(self):
        cfg = load_scope_dict(
            _cfg(
                targets={
                    "domains": ["api.example.com", "api.example.com"],
                    "ipv4": [],
                    "ipv6": [],
                    "urls": [],
                },
                endpoints=[],
            )
        )
        # two identical exact domain rules → equal specificity
        # loader creates two DomainRule with same pattern different ids
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/", transport="http"),
                policy_method="passive_recon",
                http_method="GET",
                action={},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(dec.reason_code, "rule_specificity_conflict")

    def test_root_wildcard(self):
        pat = normalize_config_path_pattern("/*")
        self.assertFalse(path_matches(pat, "/"))
        self.assertTrue(path_matches(pat, "/x"))
        exact = normalize_config_path_pattern("/")
        self.assertTrue(path_matches(exact, "/"))
        self.assertFalse(path_matches(exact, "/x"))

    def test_overnight_weekday(self):
        cfg = load_scope_dict(
            _cfg(
                endpoints=[],
                time_windows=[
                    {
                        "start": "22:00",
                        "end": "06:00",
                        "timezone": "UTC",
                        "days": ["fri", "sat"],
                    }
                ],
            )
        )
        # Friday 23:00 UTC
        fri = datetime(2026, 11, 27, 23, 0, tzinfo=timezone.utc)  # Friday
        sat = datetime(2026, 11, 28, 3, 0, tzinfo=timezone.utc)  # Saturday
        thu = datetime(2026, 11, 26, 23, 0, tzinfo=timezone.utc)  # Thursday

        def run(t):
            return evaluate(
                cfg,
                EvaluateRequest(
                    target=TargetRef(url="https://example.com/", transport="http"),
                    policy_method="passive_recon",
                    http_method="GET",
                    action={},
                    evaluation_time=t,
                ),
            )

        self.assertEqual(run(fri).decision, PolicyDecisionType.ALLOW)
        self.assertEqual(run(sat).decision, PolicyDecisionType.ALLOW)
        self.assertEqual(run(thu).reason_code, "outside_time_window")

    def test_dst_membership(self):
        cfg = load_scope_dict(
            _cfg(
                endpoints=[],
                time_windows=[
                    {
                        "start": "01:00",
                        "end": "02:00",
                        "timezone": "America/New_York",
                        "days": ["sun"],
                    }
                ],
            )
        )
        # Fall-back 2025-11-02: both 01:30 instants
        t1 = datetime(2025, 11, 2, 5, 30, tzinfo=timezone.utc)  # 01:30 EDT
        t2 = datetime(2025, 11, 2, 6, 30, tzinfo=timezone.utc)  # 01:30 EST

        def run(t):
            return evaluate(
                cfg,
                EvaluateRequest(
                    target=TargetRef(url="https://example.com/", transport="http"),
                    policy_method="passive_recon",
                    http_method="GET",
                    action={},
                    evaluation_time=t,
                ),
            )

        self.assertEqual(run(t1).decision, PolicyDecisionType.ALLOW)
        self.assertEqual(run(t2).decision, PolicyDecisionType.ALLOW)
        # spring forward 2026-03-08: 02:30 local does not exist; use 07:30 UTC = 03:30 EDT after jump
        after = datetime(2026, 3, 8, 7, 30, tzinfo=timezone.utc)
        self.assertEqual(run(after).reason_code, "outside_time_window")

    def test_key_rotate_revoke_recover(self):
        # Warm signer via creating an approval (uses internal cache)
        action = {"warm": 1}
        sh = "11" * 32
        rec = mint_approval(self.store, action, sh)
        old_id = rec.key_id
        meta2 = self.store.rotate_keys()
        self.assertNotEqual(old_id, meta2.key_id)
        self.assertEqual(self.store.get_current_key_meta().key_id, meta2.key_id)
        # Historical non-revoked key still has accurate status
        meta_old = self.store.get_key_meta(old_id)
        self.assertEqual(meta_old.status, "active")
        # Historical approval still verifies with rotated (non-revoked) key
        self.store.verify_approval(
            rec.approval_id,
            action=action,
            scope_hash=sh,
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        # Revoke current
        current = self.store.get_current_key_meta().key_id
        self.store.revoke_key(current)
        meta_rev = self.store.get_key_meta(current)
        self.assertEqual(meta_rev.status, "revoked")
        self.assertEqual(self.store.get_current_key_meta().status, "revoked")
        # Signing with revoked current fails closed
        with self.assertRaises(KeyLifecycleError):
            self.store._invalidate_approval_cache()
            self.store._approval_store()
        # recover: env + confirm gates (misuse controls, not authentication)
        raw = os.urandom(32)
        with self.assertRaises(KeyLifecycleError):
            self.store.recover_key_from_backup(
                "kms_recovered_test",
                raw,
                set_current=True,
                confirm=True,
                operator_claim="local-operator",
            )
        os.environ["CYBEROPS_ALLOW_KEY_RECOVERY"] = "1"
        try:
            recovered = self.store.recover_key_from_backup(
                "kms_recovered_test",
                raw,
                set_current=True,
                confirm=True,
                operator_claim="local-operator",
            )
            self.assertEqual(recovered.key_id, "kms_recovered_test")
            self.assertFalse(hasattr(recovered, "key_bytes"))
            self.assertEqual(self.store.get_current_key_meta().key_id, "kms_recovered_test")
        finally:
            os.environ.pop("CYBEROPS_ALLOW_KEY_RECOVERY", None)

    def test_atomic_key_write_cleans_tmp_on_failure(self):
        """Interrupted atomic writes must not leave durable .tmp material behind."""
        from cyberops_foundation.key_lifecycle import KeyLifecycle

        kl = self.store._keys
        path = kl.keys_dir / "kms_atomic_fail.key"
        real_open = os.open

        def boom(path_s, flags, mode=0o777):
            if str(path_s).endswith(".key.tmp"):
                raise OSError("simulated write interrupt")
            return real_open(path_s, flags, mode)

        with unittest.mock.patch("os.open", side_effect=boom):
            with self.assertRaises(OSError):
                kl._atomic_write_bytes(path, os.urandom(32))
        self.assertFalse(path.exists())
        self.assertFalse((kl.keys_dir / "kms_atomic_fail.key.tmp").exists())

    def test_migration_from_001_only(self):
        tmp = Path(tempfile.mkdtemp(prefix="mig-"))
        try:
            db = tmp / "db"
            db.mkdir()
            path = db / "foundation.sqlite3"
            conn = sqlite3.connect(path)
            sql001 = (
                Path(__file__).resolve().parents[1]
                / "cyberops_foundation"
                / "migrations"
                / "001_initial.sql"
            ).read_text()
            conn.executescript(sql001)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at, name) VALUES (1, ?, ?)",
                (utc_now().isoformat(), "001_initial.sql"),
            )
            conn.commit()
            conn.close()
            store = FoundationStore(tmp)
            try:
                rows = store._conn.execute(
                    "SELECT version FROM schema_migrations ORDER BY version"
                ).fetchall()
                vers = [r[0] for r in rows]
                self.assertIn(1, vers)
                self.assertIn(2, vers)
                self.assertIn(3, vers)
                store._conn.execute("SELECT purpose FROM confirmation_events LIMIT 0")
            finally:
                store.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_non_http_happy_path(self):
        cfg = load_scope_dict(_cfg(endpoints=[]))
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(hostname="example.com", transport="non_http"),
                policy_method="passive_recon",
                http_method=None,
                action={},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)

    def test_url_include_match(self):
        cfg = load_scope_dict(_cfg(endpoints=[]))
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://shop.example.com/api/v1", transport="http"),
                policy_method="passive_recon",
                http_method="GET",
                action={},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.ALLOW)
        bad = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="http://shop.example.com/api/v1", transport="http"),
                policy_method="passive_recon",
                http_method="GET",
                action={},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(bad.decision, PolicyDecisionType.DENY)

    def test_policy_required_for_matrix(self):
        cfg = load_scope_dict(_cfg())
        # allow + required_for without approval
        d1 = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action={"m": 1},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(d1.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        # deny
        d2 = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="exploitation",
                http_method="GET",
                action={},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(d2.reason_code, "method_denied")


class TestUnrelatedHostNaming(unittest.TestCase):
    def test_endpoint_does_not_authorize_unrelated_host(self):
        """Same path on unrelated host is not authorized by the api.example.com endpoint."""
        cfg = load_scope_dict(
            _cfg(
                targets={
                    "domains": [],
                    "ipv4": [],
                    "ipv6": [],
                    "urls": [],
                }
            )
        )
        dec = evaluate(
            cfg,
            EvaluateRequest(
                target=TargetRef(
                    url="https://evil.example.com/api/users/1", transport="http"
                ),
                policy_method="passive_recon",
                http_method="GET",
                action={},
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.DENY)
        self.assertEqual(dec.reason_code, "out_of_scope")


class TestPublicApiKeyIsolation(StoreCase):
    def test_no_public_key_byte_exposure(self):
        self.assertFalse(hasattr(self.store, "keys"))
        self.assertFalse(hasattr(self.store, "approvals"))
        meta = self.store.get_current_key_meta()
        self.assertTrue(hasattr(meta, "key_id"))
        self.assertFalse(hasattr(meta, "key"))
        self.assertFalse(hasattr(meta, "key_bytes"))
        # Package exports must not invite ApprovalStore(key=...) as the key API
        self.assertNotIn("ApprovalStore", cyberops_pkg.__all__)
        self.assertFalse(hasattr(approvals_mod, "sign_approval_body"))
        # create_approval_grant returns receipt only
        action = {"iso": 1}
        sh = "22" * 32
        rec = mint_approval(self.store, action, sh)
        grant = self.store.create_approval_grant(
            rec.approval_id,
            action=action,
            scope_hash=sh,
            evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        self.assertIsInstance(grant, ApprovalGrant)
        self.assertFalse(isinstance(grant, tuple))

    def test_forged_approval_via_foreign_signer_not_accepted(self):
        """Ordinary callers cannot make evaluate_and_record accept a foreign-key forged row."""
        action = {"forge": 1}
        sh = "33" * 32
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        # Insert a row with garbage signature — store verify must fail
        self.store._conn.execute(
            "INSERT INTO approvals(approval_id, action_fingerprint, scope_hash, "
            "payload_json, approved_at, expires_at, revoked) VALUES (?,?,?,?,?,?,?)",
            (
                "apr_forged_row",
                compute_action_fingerprint(action),
                sh,
                json.dumps(
                    {
                        "schema_version": "1.1.0",
                        "approval_id": "apr_forged_row",
                        "action_fingerprint": compute_action_fingerprint(action),
                        "scope_hash": sh,
                        "approved_at": utc_now().isoformat(),
                        "operator_identity": "local-operator",
                        "expires_at": (utc_now() + timedelta(days=1)).isoformat(),
                        "revoked": False,
                        "revoked_at": None,
                        "signing_alg": "HMAC-SHA256",
                        "signature": "00" * 32,
                        "key_id": self.store.get_current_key_meta().key_id,
                        "confirmation_event_id": "cev_x",
                        "nonce_hash": "11" * 32,
                        "action_summary": "",
                        "source": "explicit_user_confirmation",
                    },
                    sort_keys=True,
                ),
                utc_now().isoformat(),
                (utc_now() + timedelta(days=1)).isoformat(),
                0,
            ),
        )
        dec = self.store.evaluate_and_record(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
                approval_id="apr_forged_row",
            ),
        )
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        self.assertEqual(dec.reason_code, "approval_unverified")

    def test_g2_public_surface_no_key_retrieval_route(self):
        """Ordinary package API must not retrieve HMAC bytes or expose keys attribute."""
        self.assertNotIn("KeyLifecycle", cyberops_pkg.__all__)
        self.assertNotIn("ApprovalStore", cyberops_pkg.__all__)
        self.assertFalse(hasattr(FoundationStore, "keys"))
        self.assertFalse(hasattr(self.store, "keys"))
        # Public meta APIs
        for obj in (
            self.store.get_current_key_meta(),
            self.store.get_key_meta(self.store.get_current_key_meta().key_id),
        ):
            dumped = json.dumps(obj.__dict__, default=str)
            self.assertNotIn("key_bytes", dumped)
            self.assertNotRegex(dumped, r'"key"\s*:')
        # Internal helpers exist but are naming conventions only (same-process honesty)
        self.assertTrue(hasattr(self.store._keys, "_load_key_material"))
        self.assertTrue(hasattr(self.store, "_approval_store"))
        self.assertTrue(hasattr(confirmation_mod, "verify_confirmation_issuance"))
        self.assertFalse(hasattr(confirmation_mod, "seal_confirmation_event"))
        # _verify_approval_record must not return raw key bytes
        action = {"g2": 1}
        sh = "44" * 32
        rec = mint_approval(self.store, action, sh)
        out = self.store._verify_approval_record(
            rec.approval_id,
            action=action,
            scope_hash=sh,
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        self.assertIsInstance(out, ApprovalRecord)
        self.assertFalse(isinstance(out, tuple))


class TestKeyRotationCeremonyConcurrency(StoreCase):
    """Same-process: rotation during unlocked ceremony must fail closed."""

    def test_rotate_during_paused_ceremony_rejects_stale_event(self):
        class PausableCeremony:
            is_test_ceremony = True

            def __init__(self):
                self.entered = threading.Event()
                self.release = threading.Event()
                self.challenge = None

            def prompt_confirmation(self, *, challenge, purpose, subject_fingerprint,
                                    action_fingerprint, operator_claim):
                self.challenge = challenge
                self.entered.set()
                if not self.release.wait(timeout=5.0):
                    raise ConfirmationError("ceremony pause timed out")
                return challenge

        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            action = {"race": 1}
            sh = "88" * 32
            fp = compute_action_fingerprint(action)
            cer = PausableCeremony()
            old_key = self.store.get_current_key_meta().key_id
            result: dict = {"exc": None, "event": None}

            def issuer():
                try:
                    result["event"] = self.store.issue_confirmation_event(
                        cer,
                        purpose=PURPOSE_APPROVAL,
                        subject_fingerprint=fp,
                        action_fingerprint=fp,
                        scope_hash=sh,
                        operator_claim="local-operator",
                    )
                except Exception as exc:  # noqa: BLE001 — capture for main thread
                    result["exc"] = exc

            t = threading.Thread(target=issuer)
            t.start()
            self.assertTrue(cer.entered.wait(timeout=5.0))
            # Rotate while ceremony is paused (lock not held by ceremony)
            new_meta = self.store.rotate_keys()
            self.assertNotEqual(new_meta.key_id, old_key)
            self.assertEqual(self.store.get_current_key_meta().key_id, new_meta.key_id)
            # DB statuses consistent
            rows = {
                r["key_id"]: r["status"]
                for r in self.store._conn.execute(
                    "SELECT key_id, status FROM hmac_keys"
                ).fetchall()
            }
            self.assertEqual(rows[old_key], "retired")
            self.assertEqual(rows[new_meta.key_id], "active")
            # Cached signer must track new key
            self.store._invalidate_approval_cache()
            with self.store._lock:
                signer = self.store._approval_store()
            self.assertEqual(signer.key_id, new_meta.key_id)

            cer.release.set()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
            self.assertIsInstance(result["exc"], ConfirmationError)
            self.assertIn("no longer current", str(result["exc"]))
            self.assertIsNone(result["event"])
            # No stale event persisted
            count = self.store._conn.execute(
                "SELECT COUNT(*) AS c FROM confirmation_events"
            ).fetchone()["c"]
            self.assertEqual(count, 0)

            # Normal path still works after rotation
            rec = mint_approval(self.store, action, sh)
            self.assertEqual(rec.key_id, new_meta.key_id)
            self.store.verify_approval(
                rec.approval_id,
                action=action,
                scope_hash=sh,
                now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_historical_approval_after_rotation_and_revocation(self):
        action = {"hist": 1}
        sh = "99" * 32
        rec = mint_approval(self.store, action, sh)
        old_key = rec.key_id
        self.store.rotate_keys()
        # Historical verify still OK while old key not revoked
        self.store.verify_approval(
            rec.approval_id,
            action=action,
            scope_hash=sh,
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        self.store.revoke_key(old_key)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(
                rec.approval_id,
                action=action,
                scope_hash=sh,
                now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )

    def test_concurrent_consume_still_atomic_after_lock_changes(self):
        f = create_finding(category="xss", title="race-consume")
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        ev = mint_finding_confirm_event(self.store, f.finding_id, "aa" * 32)
        errors: list = []
        ok = []

        def worker():
            try:
                self.store.confirm_finding(
                    f.finding_id,
                    confirmation_event_id=ev.event_id,
                    operator_identity="local-operator",
                )
                ok.append(1)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(len(ok), 1)
        self.assertTrue(all(isinstance(e, ConfirmationError) for e in errors))
        self.assertEqual(
            self.store.get_finding(f.finding_id).status, FindingStatus.CONFIRMED
        )


class TestStoreWorkflowRuntimeRegression(StoreCase):
    """
    Exercises FoundationStore methods end-to-end (G1 runtime paths that previously
    referenced self.keys.load_key / approval_store()).
    """

    def test_issue_persist_verify_approve_revoke_rotate(self):
        from cyberops_foundation.testing.confirmation_scripted import (
            ScriptedConfirmationCeremony,
        )

        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            action = {"wf": 1}
            sh = "55" * 32
            fp = compute_action_fingerprint(action)
            # Issuance + persistence
            ev = self.store.issue_confirmation_event(
                ScriptedConfirmationCeremony(echo_challenge=True),
                purpose=PURPOSE_APPROVAL,
                subject_fingerprint=fp,
                action_fingerprint=fp,
                scope_hash=sh,
                operator_claim="local-operator",
            )
            loaded = self.store.get_confirmation_event(ev.event_id)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.status, "pending")
            # Approval creation from confirmation
            rec = self.store.create_approval_from_event(
                ev.event_id,
                action=action,
                scope_hash=sh,
                allow_test_event=True,
            )
            # Approval verification
            vap = self.store.verify_approval(
                rec.approval_id,
                action=action,
                scope_hash=sh,
                now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )
            self.assertEqual(vap.approval_id, rec.approval_id)
            # Historical verify after rotation
            old_key = rec.key_id
            self.store.rotate_keys()
            self.store.verify_approval(
                rec.approval_id,
                action=action,
                scope_hash=sh,
                now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )
            # Revoke approval
            revoked = self.store.revoke_approval(rec.approval_id)
            self.assertTrue(revoked.revoked)
            with self.assertRaises(ApprovalError):
                self.store.verify_approval(
                    rec.approval_id,
                    action=action,
                    scope_hash=sh,
                    now=datetime(2026, 1, 1, tzinfo=timezone.utc),
                )
            # Key revocation fails closed for new signing / historical verify of other keys
            self.store.revoke_key(old_key)
            action2 = {"wf": 2}
            # Current key still active after revoking old
            rec2 = mint_approval(self.store, action2, sh)
            self.store.revoke_key(rec2.key_id)
            with self.assertRaises(ApprovalError):
                self.store.verify_approval(
                    rec2.approval_id,
                    action=action2,
                    scope_hash=sh,
                    now=datetime(2026, 1, 1, tzinfo=timezone.utc),
                )
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_finding_confirm_atomic_and_expired_confirmation(self):
        from cyberops_foundation.testing.confirmation_scripted import (
            ScriptedConfirmationCeremony,
        )

        os.environ["CYBEROPS_ALLOW_TEST_CONFIRMATION"] = "1"
        try:
            f = create_finding(category="xss", title="wf-find")
            self.store.upsert_finding(f)
            self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
            sh = "66" * 32
            ev = mint_finding_confirm_event(self.store, f.finding_id, sh)
            confirmed = self.store.confirm_finding(
                f.finding_id,
                confirmation_event_id=ev.event_id,
                operator_identity="local-operator",
            )
            self.assertEqual(confirmed.status, FindingStatus.CONFIRMED)
            # Atomic one-time consume
            with self.assertRaises(ConfirmationError):
                self.store.confirm_finding(
                    f.finding_id,
                    confirmation_event_id=ev.event_id,
                    operator_identity="local-operator",
                )
            # Expired confirmation rejected after ceremony (negative TTL → past expires_at)
            subject = compute_action_fingerprint({"x": 1})
            with self.assertRaises(ConfirmationError):
                self.store.issue_confirmation_event(
                    ScriptedConfirmationCeremony(echo_challenge=True),
                    purpose=PURPOSE_APPROVAL,
                    subject_fingerprint=subject,
                    action_fingerprint=subject,
                    scope_hash=sh,
                    operator_claim="local-operator",
                    ttl_seconds=-1,
                )
            # Wrong challenge rejected
            with self.assertRaises(ConfirmationError):
                self.store.issue_confirmation_event(
                    ScriptedConfirmationCeremony(typed_response="CONFIRMED:nope"),
                    purpose=PURPOSE_APPROVAL,
                    subject_fingerprint=subject,
                    action_fingerprint=subject,
                    scope_hash=sh,
                    operator_claim="local-operator",
                )
        finally:
            os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)

    def test_public_evaluate_still_non_authorizing(self):
        action = {"eval": 1}
        sh = "77" * 32
        cfg = load_scope_dict(_cfg())
        cfg.config_hash = sh
        rec = mint_approval(self.store, action, sh)
        grant = self.store.create_approval_grant(
            rec.approval_id,
            action=action,
            scope_hash=sh,
            evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        # Public evaluate ignores grants / approval_id kwargs if somehow passed via request only
        req = EvaluateRequest(
            target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
            policy_method="active_web_scanning",
            http_method="GET",
            action=action,
            evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        dec = evaluate(cfg, req)
        self.assertEqual(dec.decision, PolicyDecisionType.REQUIRE_EXPLICIT_APPROVAL)
        # Trusted path authorizes
        trusted = self.store.evaluate_and_record(
            cfg,
            EvaluateRequest(
                target=TargetRef(url="https://api.example.com/api/users/1", transport="http"),
                policy_method="active_web_scanning",
                http_method="GET",
                action=action,
                evaluation_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
                approval_id=rec.approval_id,
            ),
        )
        self.assertEqual(trusted.decision, PolicyDecisionType.ALLOW)
        self.assertIsInstance(grant, ApprovalGrant)


_HOLD_ROOT_SCRIPT = r"""
import sys
from cyberops_foundation.store import FoundationStore
s = FoundationStore(sys.argv[1])
print("READY", flush=True)
sys.stdin.read()
s.close()
"""


class TestStorageRootExclusivity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="own-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _env(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1]) + os.pathsep + env.get(
            "PYTHONPATH", ""
        )
        return env

    def test_second_instance_same_process_rejected(self):
        with self.assertRaises(StoreOwnershipError):
            FoundationStore(self.tmp)

    def test_second_process_rejected(self):
        proc = subprocess.Popen(
            [sys.executable, "-c", _HOLD_ROOT_SCRIPT, str(self.tmp)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._env(),
        )
        # This test's setUp store already owns root — child must fail.
        out, err = proc.communicate(timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("StoreOwnershipError", err + out)

    def test_second_process_rejected_while_child_holds(self):
        self.store.close()
        proc = subprocess.Popen(
            [sys.executable, "-c", _HOLD_ROOT_SCRIPT, str(self.tmp)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._env(),
        )
        try:
            line = proc.stdout.readline()
            self.assertIn("READY", line)
            with self.assertRaises(StoreOwnershipError):
                FoundationStore(self.tmp)
        finally:
            if proc.stdin:
                proc.stdin.write("x\n")
            proc.communicate(timeout=10)

    def test_ownership_released_after_close(self):
        self.store.close()
        s2 = FoundationStore(self.tmp)
        try:
            self.assertEqual(
                s2.get_current_key_meta().key_id,
                s2.get_current_key_meta().key_id,
            )
        finally:
            s2.close()

    def test_ownership_released_after_process_kill(self):
        self.store.close()
        proc = subprocess.Popen(
            [sys.executable, "-c", _HOLD_ROOT_SCRIPT, str(self.tmp)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._env(),
        )
        line = proc.stdout.readline()
        self.assertIn("READY", line)
        proc.kill()
        proc.communicate(timeout=10)
        s2 = FoundationStore(self.tmp)
        s2.close()

    def test_constructor_failure_releases_ownership(self):
        self.store.close()
        with unittest.mock.patch.object(
            FoundationStore, "_migrate", side_effect=RuntimeError("boom")
        ):
            with self.assertRaises(RuntimeError):
                FoundationStore(self.tmp)
        s2 = FoundationStore(self.tmp)
        s2.close()

    def test_independent_roots_open_together(self):
        other = Path(tempfile.mkdtemp(prefix="own2-"))
        try:
            s2 = FoundationStore(other)
            s2.initialize_keys()
            self.assertNotEqual(
                self.store.get_current_key_meta().key_id,
                s2.get_current_key_meta().key_id,
            )
            s2.close()
        finally:
            shutil.rmtree(other, ignore_errors=True)

    def test_catalog_mismatch_reconciled_to_filesystem_current(self):
        old_id = self.store.get_current_key_meta().key_id
        keys_dir = self.tmp / "keys" / "hmac"
        new_id = "kms_partial_rotate_test"
        (keys_dir / f"{new_id}.key").write_bytes(os.urandom(32))
        os.chmod(keys_dir / f"{new_id}.key", 0o600)
        (keys_dir / "current").write_text(new_id, encoding="utf-8")
        # DB still lists old_id as active — simulated SQLite miss after pointer swap
        self.store.close()
        s2 = FoundationStore(self.tmp)
        try:
            self.assertEqual(s2.get_current_key_meta().key_id, new_id)
            rows = {
                r["key_id"]: r["status"]
                for r in s2._conn.execute("SELECT key_id, status FROM hmac_keys")
            }
            self.assertEqual(rows[new_id], "active")
            self.assertEqual(rows[old_id], "retired")
            self.assertNotEqual(rows.get(old_id), "active")
        finally:
            s2.close()

    def test_missing_pointer_with_catalog_fails_closed(self):
        self.store.close()
        (self.tmp / "keys" / "hmac" / "current").unlink()
        with self.assertRaises(KeyLifecycleError) as ctx:
            FoundationStore(self.tmp)
        self.assertIn("current key pointer is missing", str(ctx.exception))

    def test_revoked_current_fails_closed_on_open(self):
        kid = self.store.get_current_key_meta().key_id
        self.store.revoke_key(kid)
        self.store.close()
        with self.assertRaises(KeyLifecycleError) as ctx:
            FoundationStore(self.tmp)
        self.assertIn("revoked", str(ctx.exception).lower())
        # Failed open must release lock so a later open can be attempted
        # (still fails until repaired — lock not held)
        with self.assertRaises(KeyLifecycleError):
            FoundationStore(self.tmp)

    def test_truncated_current_key_rejected(self):
        kid = self.store.get_current_key_meta().key_id
        self.store.close()
        (self.tmp / "keys" / "hmac" / f"{kid}.key").write_bytes(b"x" * 8)
        with self.assertRaises(KeyLifecycleError) as ctx:
            FoundationStore(self.tmp)
        self.assertRegex(str(ctx.exception), r"corrupt/short|invalid")
        # lock released — second attempt still fails validation, not ownership
        with self.assertRaises(KeyLifecycleError):
            FoundationStore(self.tmp)

    def test_empty_current_key_rejected(self):
        kid = self.store.get_current_key_meta().key_id
        self.store.close()
        (self.tmp / "keys" / "hmac" / f"{kid}.key").write_bytes(b"")
        with self.assertRaises(KeyLifecycleError):
            FoundationStore(self.tmp)

    def test_missing_current_key_file_rejected(self):
        kid = self.store.get_current_key_meta().key_id
        self.store.close()
        (self.tmp / "keys" / "hmac" / f"{kid}.key").unlink()
        with self.assertRaises(KeyLifecycleError):
            FoundationStore(self.tmp)

    def test_malformed_current_pointer_rejected(self):
        self.store.close()
        (self.tmp / "keys" / "hmac" / "current").write_text("!!!bad!!!", encoding="utf-8")
        with self.assertRaises(KeyLifecycleError):
            FoundationStore(self.tmp)

    def test_empty_current_pointer_rejected(self):
        self.store.close()
        (self.tmp / "keys" / "hmac" / "current").write_text("   \n", encoding="utf-8")
        with self.assertRaises(KeyLifecycleError):
            FoundationStore(self.tmp)

    def test_lock_fd_not_inheritable(self):
        self.assertFalse(os.get_inheritable(self.store._lock_fd))


class TestClosedStateContract(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="closed-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()
        self.keys_dir = self.tmp / "keys" / "hmac"

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fs_snapshot(self):
        return (
            sorted(p.name for p in self.keys_dir.iterdir()),
            {
                p.name: (p.read_bytes() if p.suffix == ".key" else p.read_text())
                for p in self.keys_dir.iterdir()
                if p.is_file()
            },
        )

    def _db_snapshot(self):
        """Read-only sqlite snapshot via a side connection (store may be closed)."""
        conn = sqlite3.connect(str(self.tmp / "db" / "foundation.sqlite3"))
        try:
            audit_n = conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            keys = list(
                conn.execute(
                    "SELECT key_id, status FROM hmac_keys ORDER BY key_id"
                ).fetchall()
            )
            findings_n = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            evidence_n = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            conf_n = conn.execute(
                "SELECT COUNT(*) FROM confirmation_events"
            ).fetchone()[0]
            return (audit_n, keys, findings_n, evidence_n, conf_n)
        finally:
            conn.close()

    def _public_closed_calls(self, kid: str):
        """Every public open-store method invoked after close (table-driven)."""
        from cyberops_foundation.confirmation import ConfirmationEvent
        from cyberops_foundation.schema import EvidenceKind, EvidenceMeta, create_finding

        class _DummyCeremony:
            is_test_ceremony = True

            def prompt_confirmation(self, **kwargs):
                return kwargs.get("challenge")

        finding = create_finding(
            category="xss",
            title="t",
            description="d",
            status=FindingStatus.OBSERVED,
        )
        ev_meta = EvidenceMeta(
            evidence_id="ev_closed",
            kind=EvidenceKind.METADATA,
            source_tool="test",
            collected_at=utc_now(),
            sha256="a" * 64,
            relative_path="x",
        )
        fake_cev = ConfirmationEvent(
            event_id="cev_x",
            nonce_hash="n" * 64,
            action_fingerprint="a" * 64,
            scope_hash="s" * 64,
            operator_claim="local-operator",
            created_at=utc_now(),
            expires_at=utc_now() + timedelta(hours=1),
            key_id_at_issue=kid,
            status="pending",
            purpose=PURPOSE_APPROVAL,
            subject_fingerprint="b" * 64,
            is_test_ceremony=True,
            issuance_mac="",
        )
        cfg = load_scope_dict(_cfg())
        action = {"op": "closed"}
        et = datetime(2026, 1, 1, tzinfo=timezone.utc)
        req = EvaluateRequest(
            target=TargetRef(hostname="api.example.com"),
            policy_method="passive_recon",
            http_method=None,
            action=action,
            evaluation_time=et,
        )
        return [
            ("audit", lambda: self.store.audit("x", "y", "z")),
            ("initialize_keys", lambda: self.store.initialize_keys()),
            ("rotate_keys", lambda: self.store.rotate_keys()),
            ("revoke_key", lambda: self.store.revoke_key(kid)),
            ("get_current_key_meta", lambda: self.store.get_current_key_meta()),
            ("get_key_meta", lambda: self.store.get_key_meta(kid)),
            ("is_key_revoked", lambda: self.store.is_key_revoked(kid)),
            (
                "recover_key_from_backup",
                lambda: self.store.recover_key_from_backup(
                    "kms_should_not_exist",
                    os.urandom(32),
                    set_current=True,
                    confirm=True,
                    operator_claim="local-operator",
                ),
            ),
            (
                "issue_confirmation_event",
                lambda: self.store.issue_confirmation_event(
                    _DummyCeremony(),
                    purpose=PURPOSE_APPROVAL,
                    subject_fingerprint="a" * 64,
                    action_fingerprint="a" * 64,
                    scope_hash="s" * 64,
                    operator_claim="local-operator",
                ),
            ),
            ("save_confirmation_event", lambda: self.store.save_confirmation_event(fake_cev)),
            ("get_confirmation_event", lambda: self.store.get_confirmation_event("cev_x")),
            (
                "create_approval_from_event",
                lambda: self.store.create_approval_from_event(
                    "cev_x", action=action, scope_hash="s" * 64, allow_test_event=True
                ),
            ),
            ("get_approval", lambda: self.store.get_approval("apr_x")),
            ("revoke_approval", lambda: self.store.revoke_approval("apr_x")),
            (
                "validate_approval_for_action",
                lambda: self.store.validate_approval_for_action(
                    "apr_x", action=action
                ),
            ),
            (
                "verify_approval",
                lambda: self.store.verify_approval("apr_x", action=action),
            ),
            (
                "create_approval_grant",
                lambda: self.store.create_approval_grant(
                    "apr_x", action=action, scope_hash="s" * 64, evaluation_time=et
                ),
            ),
            (
                "authorize_approval_for_request",
                lambda: self.store.authorize_approval_for_request(
                    "apr_x",
                    action=action,
                    evaluation_time=et,
                    scope_hash="s" * 64,
                ),
            ),
            ("save_scope_draft", lambda: self.store.save_scope_draft(cfg)),
            ("activate_scope_config", lambda: self.store.activate_scope_config("cfg_x")),
            (
                "get_active_scope_config",
                lambda: self.store.get_active_scope_config("eng_r"),
            ),
            ("evaluate_and_record", lambda: self.store.evaluate_and_record(cfg, req)),
            ("upsert_finding", lambda: self.store.upsert_finding(finding)),
            (
                "transition_finding",
                lambda: self.store.transition_finding(
                    "find_x", FindingStatus.SUSPECTED
                ),
            ),
            (
                "confirm_finding",
                lambda: self.store.confirm_finding(
                    "find_x", confirmation_event_id="cev_x"
                ),
            ),
            ("reopen_finding", lambda: self.store.reopen_finding("find_x")),
            ("get_finding", lambda: self.store.get_finding("find_x")),
            ("list_findings", lambda: self.store.list_findings()),
            ("add_evidence", lambda: self.store.add_evidence(ev_meta)),
            ("get_evidence", lambda: self.store.get_evidence("ev_closed")),
            ("verify_evidence", lambda: self.store.verify_evidence("ev_closed")),
        ]

    def test_every_public_method_rejects_after_close(self):
        kid = self.store.get_current_key_meta().key_id
        calls = self._public_closed_calls(kid)
        self.assertEqual(len(calls), 31)
        self.store.close()
        for name, call in calls:
            with self.subTest(method=name):
                with self.assertRaises(StoreClosedError):
                    call()

    def test_enter_rejects_closed_store(self):
        self.store.close()
        with self.assertRaises(StoreClosedError):
            self.store.__enter__()

    def test_lifecycle_after_close_does_not_mutate_fs(self):
        kid = self.store.get_current_key_meta().key_id
        self.store.close()
        names0, data0 = self._fs_snapshot()
        for name, call in self._public_closed_calls(kid):
            with self.subTest(method=name):
                with self.assertRaises(StoreClosedError):
                    call()
        names1, data1 = self._fs_snapshot()
        self.assertEqual(names0, names1)
        self.assertEqual(data0, data1)
        self.assertFalse((self.keys_dir / f"{kid}.revoked").exists())
        self.assertFalse((self.keys_dir / "kms_should_not_exist.key").exists())

    def test_no_sqlite_or_audit_mutation_after_close(self):
        kid = self.store.get_current_key_meta().key_id
        before = self._db_snapshot()
        self.store.close()
        for name, call in self._public_closed_calls(kid):
            with self.subTest(method=name):
                with self.assertRaises(StoreClosedError):
                    call()
        after = self._db_snapshot()
        self.assertEqual(before, after)

    def test_double_close_safe(self):
        self.store.close()
        self.store.close()

    def test_context_manager_closes(self):
        root = Path(tempfile.mkdtemp(prefix="cm-"))
        try:
            with FoundationStore(root) as s:
                s.initialize_keys()
            with self.assertRaises(StoreClosedError):
                s.get_current_key_meta()
            with self.assertRaises(StoreClosedError):
                s.__enter__()
            s2 = FoundationStore(root)
            s2.close()
        finally:
            shutil.rmtree(root, ignore_errors=True)


class TestEvidenceVaultLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="vault-life-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _evidence_snapshot(self):
        root = self.tmp / "evidence"
        files = {}
        if root.exists():
            for p in root.rglob("*"):
                if p.is_file():
                    files[str(p.relative_to(root))] = p.read_bytes()
        return files

    def _mutating_calls(self, vault, src_file: Path):
        from cyberops_foundation.schema import EvidenceKind

        return [
            (
                "store_bytes",
                lambda: vault.store_bytes(
                    b"stale-write",
                    kind=EvidenceKind.METADATA,
                    source_tool="test",
                ),
            ),
            (
                "store_http_exchange",
                lambda: vault.store_http_exchange(
                    request={"headers": {}},
                    response={"headers": {}},
                    source_tool="test",
                ),
            ),
            (
                "store_file_reference",
                lambda: vault.store_file_reference(
                    src_file,
                    kind=EvidenceKind.RAW_TOOL_OUTPUT,
                    source_tool="test",
                ),
            ),
        ]

    def _read_calls(self, vault, meta):
        return [
            ("verify", lambda: vault.verify(meta)),
            ("read_bytes", lambda: vault.read_bytes(meta)),
            (
                "object_path_for_hash",
                lambda: vault.object_path_for_hash(meta.sha256),
            ),
        ]

    def test_open_vault_mutations_and_reads_work(self):
        from cyberops_foundation.schema import EvidenceKind

        vault = self.store.vault
        meta = vault.store_bytes(
            b"open-ok", kind=EvidenceKind.METADATA, source_tool="t"
        )
        self.assertTrue(vault.verify(meta))
        self.assertEqual(vault.read_bytes(meta), b"open-ok")
        self.assertTrue(vault.object_path_for_hash(meta.sha256).is_file())
        self.store.add_evidence(meta)
        self.assertTrue(self.store.verify_evidence(meta.evidence_id))

    def test_held_vault_rejects_all_ops_after_close_without_fs_mutation(self):
        from cyberops_foundation.schema import EvidenceKind

        vault = self.store.vault
        meta = vault.store_bytes(
            b"before-close", kind=EvidenceKind.METADATA, source_tool="t"
        )
        src = self.tmp / "ingest.bin"
        src.write_bytes(b"ingest-me")
        before = self._evidence_snapshot()
        self.store.close()

        # Public attribute remains usable (not None / AttributeError)
        self.assertIs(self.store.vault, vault)
        for name, call in self._mutating_calls(vault, src) + self._read_calls(
            vault, meta
        ):
            with self.subTest(method=name):
                with self.assertRaises(StoreClosedError):
                    call()
        self.assertEqual(self._evidence_snapshot(), before)
        # store.vault interface also StoreClosedError
        with self.assertRaises(StoreClosedError):
            self.store.vault.store_bytes(
                b"via-attr", kind=EvidenceKind.METADATA, source_tool="t"
            )

    def test_stale_vault_cannot_mutate_after_second_store_owns_root(self):
        from cyberops_foundation.schema import EvidenceKind

        stale = self.store.vault
        src = self.tmp / "ingest2.bin"
        src.write_bytes(b"x")
        self.store.close()

        s2 = FoundationStore(self.tmp)
        try:
            before = {
                str(p.relative_to(self.tmp / "evidence")): p.read_bytes()
                for p in (self.tmp / "evidence").rglob("*")
                if p.is_file()
            }
            for name, call in self._mutating_calls(stale, src):
                with self.subTest(method=name):
                    with self.assertRaises(StoreClosedError):
                        call()
            after = {
                str(p.relative_to(self.tmp / "evidence")): p.read_bytes()
                for p in (self.tmp / "evidence").rglob("*")
                if p.is_file()
            }
            self.assertEqual(before, after)
            # New owner's vault works
            meta = s2.vault.store_bytes(
                b"owner2", kind=EvidenceKind.METADATA, source_tool="t"
            )
            self.assertTrue(s2.vault.verify(meta))
            with self.assertRaises(StoreClosedError):
                stale.verify(meta)
        finally:
            s2.close()

    def test_double_close_keeps_vault_sealed(self):
        from cyberops_foundation.schema import EvidenceKind

        vault = self.store.vault
        self.store.close()
        self.store.close()
        with self.assertRaises(StoreClosedError):
            vault.store_bytes(
                b"x", kind=EvidenceKind.METADATA, source_tool="t"
            )

    def test_constructor_failure_seals_vault_and_releases_lock(self):
        from cyberops_foundation.schema import EvidenceKind

        root = Path(tempfile.mkdtemp(prefix="vault-ctor-"))
        aborted: list = []

        def boom(_self):
            raise KeyLifecycleError("injected ctor vault seal")

        real_abort = FoundationStore._abort_constructor

        def tracking_abort(self):
            aborted.append(self)
            return real_abort(self)

        try:
            with unittest.mock.patch.object(
                FoundationStore, "_sync_hmac_catalog_to_filesystem", boom
            ), unittest.mock.patch.object(
                FoundationStore, "_abort_constructor", tracking_abort
            ):
                with self.assertRaises(KeyLifecycleError):
                    FoundationStore(root)
            self.assertEqual(len(aborted), 1)
            sealed = aborted[0].vault
            self.assertIsNotNone(sealed)
            with self.assertRaises(StoreClosedError):
                sealed.store_bytes(
                    b"ctor-stale", kind=EvidenceKind.METADATA, source_tool="t"
                )
            # Ownership released — second open works; stale vault still sealed
            s2 = FoundationStore(root)
            try:
                s2.initialize_keys()
                meta = s2.vault.store_bytes(
                    b"after-fail", kind=EvidenceKind.METADATA, source_tool="t"
                )
                self.assertTrue(s2.vault.verify(meta))
                with self.assertRaises(StoreClosedError):
                    sealed.store_bytes(
                        b"still-stale", kind=EvidenceKind.METADATA, source_tool="t"
                    )
            finally:
                s2.close()
        finally:
            shutil.rmtree(root, ignore_errors=True)


class _ConnFailProxy:
    """Wrap sqlite connection; fail selected SQL statements."""

    def __init__(self, real, predicate):
        self._real = real
        self._predicate = predicate

    def execute(self, sql, *args, **kwargs):
        if self._predicate(str(sql)):
            raise sqlite3.OperationalError(f"injected failure: {sql[:40]}")
        return self._real.execute(sql, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._real, name)


class TestKeyLifecycleFailureInjection(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="finj-"))
        self.store = FoundationStore(self.tmp)

    def tearDown(self):
        try:
            self.store.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_key_file_create_failure_leaves_no_current(self):
        kl = self.store._keys
        real = kl._atomic_write_bytes

        def boom(path, data):
            if str(path).endswith(".key"):
                raise OSError("injected key create fail")
            return real(path, data)

        with unittest.mock.patch.object(kl, "_atomic_write_bytes", side_effect=boom):
            with self.assertRaises(OSError):
                self.store.initialize_keys()
        self.assertFalse((self.tmp / "keys" / "hmac" / "current").exists())
        self.assertEqual(
            list(self.store._conn.execute("SELECT key_id FROM hmac_keys")),
            [],
        )
        # store still open and usable after repairing path — initialize works
        meta = self.store.initialize_keys()
        self.assertTrue((self.tmp / "keys" / "hmac" / "current").exists())
        self.assertEqual(self.store.get_current_key_meta().key_id, meta.key_id)

    def test_current_pointer_replace_failure_after_key_file(self):
        kl = self.store._keys
        real_text = kl._atomic_write_text

        def boom_text(path, text):
            if Path(path).name == "current":
                raise OSError("injected current pointer fail")
            return real_text(path, text)

        with unittest.mock.patch.object(kl, "_atomic_write_text", side_effect=boom_text):
            with self.assertRaises(OSError):
                self.store.initialize_keys()
        self.assertFalse((self.tmp / "keys" / "hmac" / "current").exists())
        self.assertEqual(
            list(self.store._conn.execute("SELECT key_id FROM hmac_keys")),
            [],
        )
        # orphan .key may exist; no pointer + empty catalog → open OK, then init
        self.store.close()
        s2 = FoundationStore(self.tmp)
        try:
            s2.initialize_keys()
        finally:
            s2.close()

    def test_sqlite_begin_failure_fail_closes_when_sync_also_fails(self):
        init = self.store.initialize_keys()
        self.assertEqual(init.catalog_outcome, "committed")
        old = self.store.get_current_key_meta().key_id
        real_conn = self.store._conn
        self.store._conn = _ConnFailProxy(
            real_conn, lambda sql: sql.strip().upper().startswith("BEGIN")
        )
        # rotate: FS succeeds; SQLite BEGIN fails; sync BEGIN also fails →
        # unrecoverable → KeyLifecycleError and store closed (not success).
        with self.assertRaises(KeyLifecycleError) as ctx:
            self.store.rotate_keys()
        self.assertIn("reconciliation failed", str(ctx.exception))
        self.assertTrue(self.store._closed)
        with self.assertRaises(StoreClosedError):
            self.store.get_current_key_meta()
        fs_cur = (self.tmp / "keys" / "hmac" / "current").read_text().strip()
        self.assertNotEqual(fs_cur, old)
        s2 = FoundationStore(self.tmp)
        try:
            self.assertEqual(s2.get_current_key_meta().key_id, fs_cur)
            rows = {
                r["key_id"]: r["status"]
                for r in s2._conn.execute("SELECT key_id, status FROM hmac_keys")
            }
            self.assertEqual(rows[fs_cur], "active")
            self.assertEqual(rows[old], "retired")
        finally:
            s2.close()

    def test_sqlite_insert_failure_fail_closes_when_sync_also_fails(self):
        real_conn = self.store._conn
        self.store._conn = _ConnFailProxy(
            real_conn, lambda sql: "INSERT INTO hmac_keys" in sql
        )
        # FS init succeeds; INSERT fails; sync INSERT also fails → fail-closed.
        with self.assertRaises(KeyLifecycleError) as ctx:
            self.store.initialize_keys()
        self.assertIn("reconciliation failed", str(ctx.exception))
        self.assertTrue(self.store._closed)
        fs_cur = (self.tmp / "keys" / "hmac" / "current").read_text().strip()
        s2 = FoundationStore(self.tmp)
        try:
            self.assertEqual(s2.get_current_key_meta().key_id, fs_cur)
            rows = list(s2._conn.execute("SELECT key_id, status FROM hmac_keys"))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "active")
        finally:
            s2.close()

    def test_sqlite_update_failure_fail_closes_when_sync_also_fails(self):
        self.store.initialize_keys()
        old = self.store.get_current_key_meta().key_id
        real_conn = self.store._conn

        def fail_update(sql):
            return sql.strip().upper().startswith("UPDATE")

        self.store._conn = _ConnFailProxy(real_conn, fail_update)
        with self.assertRaises(KeyLifecycleError) as ctx:
            self.store.rotate_keys()
        self.assertIn("reconciliation failed", str(ctx.exception))
        self.assertTrue(self.store._closed)
        fs_cur = (self.tmp / "keys" / "hmac" / "current").read_text().strip()
        self.assertNotEqual(fs_cur, old)
        s2 = FoundationStore(self.tmp)
        try:
            self.assertEqual(s2.get_current_key_meta().key_id, fs_cur)
            rows = {
                r["key_id"]: r["status"]
                for r in s2._conn.execute("SELECT key_id, status FROM hmac_keys")
            }
            self.assertEqual(rows[fs_cur], "active")
            if old in rows:
                self.assertNotEqual(rows[old], "active")
        finally:
            s2.close()

    def test_reconciliation_failure_closes_store_not_reported_as_success(self):
        self.store.initialize_keys()
        calls = {"n": 0}

        def boom_sync():
            calls["n"] += 1
            raise KeyLifecycleError("injected sync failure")

        real_conn = self.store._conn
        self.store._conn = _ConnFailProxy(
            real_conn, lambda sql: "INSERT INTO hmac_keys" in sql or "UPDATE hmac_keys" in sql
        )
        with unittest.mock.patch.object(
            self.store, "_sync_hmac_catalog_to_filesystem", side_effect=boom_sync
        ):
            with self.assertRaises(KeyLifecycleError) as ctx:
                self.store.rotate_keys()
        self.assertIn("reconciliation failed", str(ctx.exception).lower())
        self.assertGreaterEqual(calls["n"], 1)
        self.assertTrue(self.store._closed)
        with self.assertRaises(StoreClosedError):
            self.store.rotate_keys()
        fs_cur = (self.tmp / "keys" / "hmac" / "current").read_text().strip()
        s2 = FoundationStore(self.tmp)
        try:
            self.assertEqual(s2.get_current_key_meta().key_id, fs_cur)
        finally:
            s2.close()

    def test_committed_outcomes_for_all_lifecycle_callers(self):
        init = self.store.initialize_keys()
        self.assertEqual(init.catalog_outcome, "committed")
        rotated = self.store.rotate_keys()
        self.assertEqual(rotated.catalog_outcome, "committed")
        old = init.key_id
        outcome = self.store.revoke_key(old)
        self.assertEqual(outcome, "committed")
        os.environ["CYBEROPS_ALLOW_KEY_RECOVERY"] = "1"
        try:
            recovered = self.store.recover_key_from_backup(
                "kms_commit_ok",
                os.urandom(32),
                set_current=False,
                confirm=True,
                operator_claim="local-operator",
            )
            self.assertEqual(recovered.catalog_outcome, "committed")
            self.assertEqual(recovered.key_id, "kms_commit_ok")
        finally:
            os.environ.pop("CYBEROPS_ALLOW_KEY_RECOVERY", None)

    def test_recovered_outcomes_for_all_lifecycle_callers(self):
        """recovered ≠ ordinary commit; each caller surfaces catalog_outcome."""
        init = self.store.initialize_keys()
        self.assertEqual(init.catalog_outcome, "committed")

        def with_one_begin_fail(fn):
            real_conn = self.store._conn
            state = {"fails": 1}

            def pred(sql):
                if sql.strip().upper().startswith("BEGIN") and state["fails"] > 0:
                    state["fails"] -= 1
                    return True
                return False

            self.store._conn = _ConnFailProxy(real_conn, pred)
            try:
                return fn()
            finally:
                self.store._conn = real_conn

        rotated = with_one_begin_fail(self.store.rotate_keys)
        self.assertEqual(rotated.catalog_outcome, "recovered")
        self.assertNotEqual(rotated.key_id, init.key_id)

        old = init.key_id
        revoke_out = with_one_begin_fail(lambda: self.store.revoke_key(old))
        self.assertEqual(revoke_out, "recovered")

        os.environ["CYBEROPS_ALLOW_KEY_RECOVERY"] = "1"
        try:
            rec = with_one_begin_fail(
                lambda: self.store.recover_key_from_backup(
                    "kms_rec_ok",
                    os.urandom(32),
                    set_current=False,
                    confirm=True,
                    operator_claim="local-operator",
                )
            )
            self.assertEqual(rec.catalog_outcome, "recovered")
            self.assertEqual(rec.key_id, "kms_rec_ok")
        finally:
            os.environ.pop("CYBEROPS_ALLOW_KEY_RECOVERY", None)

        # initialize recovered: fresh store with failing first BEGIN after empty FS
        root = Path(tempfile.mkdtemp(prefix="rec-init-"))
        try:
            s = FoundationStore(root)
            real_conn = s._conn
            state = {"fails": 1}

            def pred(sql):
                if sql.strip().upper().startswith("BEGIN") and state["fails"] > 0:
                    state["fails"] -= 1
                    return True
                return False

            s._conn = _ConnFailProxy(real_conn, pred)
            init2 = s.initialize_keys()
            s._conn = real_conn
            self.assertEqual(init2.catalog_outcome, "recovered")
            self.assertEqual(s.get_current_key_meta().key_id, init2.key_id)
            s.close()
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_recovered_result_is_not_treated_as_commit(self):
        """Document: recovered means catalog repaired after SQLite failure, not commit."""
        self.store.initialize_keys()
        real_conn = self.store._conn
        state = {"fails": 1}

        def pred(sql):
            if sql.strip().upper().startswith("BEGIN") and state["fails"] > 0:
                state["fails"] -= 1
                return True
            return False

        self.store._conn = _ConnFailProxy(real_conn, pred)
        old = self.store.get_current_key_meta().key_id
        meta = self.store.rotate_keys()
        self.store._conn = real_conn
        self.assertEqual(meta.catalog_outcome, "recovered")
        self.assertNotEqual(meta.key_id, old)
        rows = {
            r["key_id"]: r["status"]
            for r in self.store._conn.execute("SELECT key_id, status FROM hmac_keys")
        }
        self.assertEqual(rows[meta.key_id], "active")
        with self.store._lock:
            signer = self.store._approval_store()
        self.assertEqual(signer.key_id, meta.key_id)

    def test_recover_set_current_true_sync_failure_fail_closes(self):
        """recover_key_from_backup(set_current=True) must not report success if sync fails."""
        self.store.initialize_keys()
        old = self.store.get_current_key_meta().key_id
        raw = os.urandom(32)
        os.environ["CYBEROPS_ALLOW_KEY_RECOVERY"] = "1"
        try:
            # Force catalog apply into recovered path, then fail post-recover sync.
            real_conn = self.store._conn
            state = {"fails": 1}

            def pred(sql):
                if sql.strip().upper().startswith("BEGIN") and state["fails"] > 0:
                    state["fails"] -= 1
                    return True
                return False

            self.store._conn = _ConnFailProxy(real_conn, pred)
            sync_calls = {"n": 0}
            real_sync = self.store._sync_hmac_catalog_to_filesystem

            def boom_sync():
                sync_calls["n"] += 1
                # Allow the sync inside _apply_hmac_catalog (recovery), fail the
                # explicit set_current sync that follows.
                if sync_calls["n"] == 1:
                    return real_sync()
                raise KeyLifecycleError("injected set_current sync failure")

            with unittest.mock.patch.object(
                self.store, "_sync_hmac_catalog_to_filesystem", side_effect=boom_sync
            ):
                with self.assertRaises(KeyLifecycleError) as ctx:
                    self.store.recover_key_from_backup(
                        "kms_set_cur_fail",
                        raw,
                        set_current=True,
                        confirm=True,
                        operator_claim="local-operator",
                    )
            self.assertIn("reconciliation failed", str(ctx.exception))
            self.assertTrue(self.store._closed)
            with self.assertRaises(StoreClosedError):
                self.store.get_current_key_meta()
            # FS may already point at recovered key; reopen must validate — not a
            # reported successful recover API result.
            fs_cur = (self.tmp / "keys" / "hmac" / "current").read_text().strip()
            self.assertEqual(fs_cur, "kms_set_cur_fail")
            self.assertNotEqual(fs_cur, old)
            s2 = FoundationStore(self.tmp)
            try:
                self.assertEqual(s2.get_current_key_meta().key_id, "kms_set_cur_fail")
            finally:
                s2.close()
        finally:
            os.environ.pop("CYBEROPS_ALLOW_KEY_RECOVERY", None)


if __name__ == "__main__":
    unittest.main()
