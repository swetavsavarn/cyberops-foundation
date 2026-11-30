"""Phase 4E-0 automated tests (updated for 4E-1 remediation)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from cyberops_foundation.approvals import ApprovalError, compute_action_fingerprint
from cyberops_foundation.schema import (
    SCHEMA_VERSION,
    FindingStatus,
    EvidenceKind,
    create_finding,
    transition_status,
    utc_now,
)
from cyberops_foundation.store import FoundationStore
from cyberops_foundation.scope_exceptions import ConfirmationError

from test_helpers import mint_approval, mint_finding_confirm_event


class FoundationTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cyberops-4e0-"))
        self.store = FoundationStore(self.tmp)
        self.store.initialize_keys()

    def tearDown(self) -> None:
        import os

        os.environ.pop("CYBEROPS_ALLOW_TEST_CONFIRMATION", None)
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestFindingSchema(FoundationTestCase):
    def test_create_and_validate_finding(self) -> None:
        f = create_finding(
            category="xss",
            subtype="reflected",
            title="Reflected XSS",
            status=FindingStatus.OBSERVED,
            asset="app.example.com",
            url="https://app.example.com/search",
            endpoint="/search",
            parameter="q",
            location="query",
            source_tool="nuclei",
            source_run_id="run1",
            confidence=0.4,
        )
        self.assertEqual(f.schema_version, SCHEMA_VERSION)
        saved = self.store.upsert_finding(f)
        loaded = self.store.get_finding(saved.finding_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.title, "Reflected XSS")

    def test_cannot_create_confirmed_without_operator(self) -> None:
        with self.assertRaises(ValueError):
            create_finding(
                category="sqli",
                title="SQLi",
                status=FindingStatus.CONFIRMED,
                confirmed_by_operator=False,
            )

    def test_cannot_transition_to_confirmed_without_flag(self) -> None:
        f = create_finding(category="xss", title="x", status=FindingStatus.VALIDATED)
        with self.assertRaises(ValueError):
            transition_status(f, FindingStatus.CONFIRMED, confirmed_by_operator=False)

    def test_secret_keys_rejected_in_extra(self) -> None:
        with self.assertRaises(ValueError):
            create_finding(category="info", title="x", extra={"api_key": "x"})

    def test_upsert_rejects_validated_ingest(self) -> None:
        f = create_finding(category="xss", title="x", status=FindingStatus.VALIDATED)
        with self.assertRaises(ValueError):
            self.store.upsert_finding(f)


class TestEvidenceVault(FoundationTestCase):
    def test_store_and_verify_integrity(self) -> None:
        meta = self.store.vault.store_bytes(
            b"raw-output-bytes",
            kind=EvidenceKind.RAW_TOOL_OUTPUT,
            source_tool="ffuf",
            run_id="r1",
        )
        self.assertTrue(self.store.vault.verify(meta))
        self.store.add_evidence(meta)
        self.assertTrue(self.store.verify_evidence(meta.evidence_id))
        path = self.store.vault.root / meta.relative_path
        path.write_bytes(b"tampered")
        self.assertFalse(self.store.verify_evidence(meta.evidence_id))

    def test_evidence_not_overwritten_on_same_hash(self) -> None:
        m1 = self.store.vault.store_bytes(
            b"same-bytes", kind=EvidenceKind.RAW_TOOL_OUTPUT, source_tool="a"
        )
        m2 = self.store.vault.store_bytes(
            b"same-bytes", kind=EvidenceKind.RAW_TOOL_OUTPUT, source_tool="b"
        )
        self.assertEqual(m1.sha256, m2.sha256)
        self.assertEqual(m1.relative_path, m2.relative_path)
        self.assertNotEqual(m1.evidence_id, m2.evidence_id)

    def test_http_exchange_redacts_auth_headers(self) -> None:
        meta = self.store.vault.store_http_exchange(
            request={"headers": {"Authorization": "Bearer SECRET", "X-Test": "1"}},
            response={"headers": {"Set-Cookie": "session=abc"}, "body": "ok"},
            source_tool="httpx",
        )
        raw = (self.store.vault.root / meta.relative_path).read_bytes()
        self.assertNotIn(b"SECRET", raw)
        self.assertNotIn(b"session=abc", raw)


class TestDedup(FoundationTestCase):
    def test_duplicate_merges_without_evidence_loss(self) -> None:
        f1 = create_finding(
            category="xss",
            title="XSS A",
            asset="a.com",
            url="https://a.com/x",
            parameter="q",
            location="query",
            source_tool="nuclei",
            confidence=0.3,
        )
        self.store.upsert_finding(f1)
        e1 = self.store.vault.store_bytes(
            b"evidence-one",
            kind=EvidenceKind.RAW_TOOL_OUTPUT,
            source_tool="nuclei",
            finding_ids=[f1.finding_id],
        )
        self.store.add_evidence(e1)
        f2 = create_finding(
            category="xss",
            title="XSS B",
            asset="a.com",
            url="https://a.com/x",
            parameter="q",
            location="query",
            source_tool="dalfox",
            confidence=0.7,
        )
        e2 = self.store.vault.store_bytes(
            b"evidence-two", kind=EvidenceKind.RAW_TOOL_OUTPUT, source_tool="dalfox"
        )
        f2.evidence_ids = [e2.evidence_id]
        self.store.add_evidence(e2)
        canonical = self.store.upsert_finding(f2)
        self.assertEqual(canonical.finding_id, f1.finding_id)
        self.assertIn(e1.evidence_id, canonical.evidence_ids)
        self.assertIn(e2.evidence_id, canonical.evidence_ids)


class TestApprovals(FoundationTestCase):
    def test_signature_roundtrip(self) -> None:
        action = {"method": "active_web_scanning", "target": "https://example.com"}
        scope_hash = "a" * 64
        rec = mint_approval(self.store, action, scope_hash)
        vap = self.store.verify_approval(rec.approval_id, action=action, scope_hash=scope_hash)
        self.assertEqual(vap.approval_id, rec.approval_id)

    def test_action_fingerprint_mismatch(self) -> None:
        action = {"method": "x", "t": 1}
        scope_hash = "b" * 64
        rec = mint_approval(self.store, action, scope_hash)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(
                rec.approval_id, action={"method": "x", "t": 2}, scope_hash=scope_hash
            )

    def test_scope_hash_mismatch(self) -> None:
        action = {"method": "x"}
        scope_hash = "c" * 64
        rec = mint_approval(self.store, action, scope_hash)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash="d" * 64)

    def test_expiry(self) -> None:
        action = {"method": "x"}
        scope_hash = "e" * 64
        rec = mint_approval(self.store, action, scope_hash, ttl_seconds=60)
        # Expiry checked with injected now past expires_at — signature still valid
        with self.assertRaises(ApprovalError) as ctx:
            self.store.verify_approval(
                rec.approval_id,
                action=action,
                scope_hash=scope_hash,
                now=rec.expires_at + timedelta(seconds=1),
            )
        self.assertIn("expired", str(ctx.exception).lower())

    def test_revocation(self) -> None:
        action = {"method": "x"}
        scope_hash = "f" * 64
        rec = mint_approval(self.store, action, scope_hash)
        self.store.revoke_approval(rec.approval_id)
        with self.assertRaises(ApprovalError):
            self.store.verify_approval(rec.approval_id, action=action, scope_hash=scope_hash)

    def test_rejects_ai_operator_identity(self) -> None:
        from cyberops_foundation.confirmation import InteractiveConfirmationCeremony
        from io import StringIO

        with self.assertRaises(ConfirmationError):
            self.store.issue_confirmation_event(
                InteractiveConfirmationCeremony(StringIO(""), StringIO()),
                purpose="approval_creation",
                subject_fingerprint="x" * 64,
                action_fingerprint="x" * 64,
                scope_hash="y" * 64,
                operator_claim="ai",
            )

    def test_rejects_non_explicit_confirmation(self) -> None:
        self.assertFalse(
            hasattr(self.store, "approvals"),
            "public approvals signer must not be exposed",
        )
        meta = self.store.get_current_key_meta()
        with self.assertRaises(ConfirmationError):
            from cyberops_foundation.confirmation import ConfirmationEvent, PURPOSE_APPROVAL

            self.store.save_confirmation_event(
                ConfirmationEvent(
                    event_id="cev_bad",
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
            )

    def test_fingerprint_changes_when_action_changes(self) -> None:
        self.assertNotEqual(
            compute_action_fingerprint({"a": 1}),
            compute_action_fingerprint({"a": 2}),
        )


class TestMigration(FoundationTestCase):
    def test_migration_applied_and_reopen(self) -> None:
        rows = self.store._conn.execute(
            "SELECT COUNT(*) AS c FROM schema_migrations"
        ).fetchone()
        self.assertGreaterEqual(rows["c"], 3)
        self.store.close()
        store2 = FoundationStore(self.tmp)
        try:
            f = create_finding(category="info", title="after-reopen")
            store2.upsert_finding(f)
            self.assertIsNotNone(store2.get_finding(f.finding_id))
        finally:
            store2.close()


class TestConfirmFinding(FoundationTestCase):
    def test_confirm_requires_confirmation_event(self) -> None:
        f = create_finding(category="xss", title="x", status=FindingStatus.OBSERVED)
        self.store.upsert_finding(f)
        self.store.transition_finding(f.finding_id, FindingStatus.VALIDATED)
        with self.assertRaises(ValueError):
            self.store.confirm_finding(f.finding_id, operator_identity="local-operator")

        ev = mint_finding_confirm_event(self.store, f.finding_id, "h" * 64)
        confirmed = self.store.confirm_finding(
            f.finding_id,
            operator_identity="local-operator",
            confirmation_event_id=ev.event_id,
        )
        self.assertEqual(confirmed.status, FindingStatus.CONFIRMED)
        with self.assertRaises(ConfirmationError):
            self.store.confirm_finding(
                f.finding_id,
                operator_identity="local-operator",
                confirmation_event_id=ev.event_id,
            )


if __name__ == "__main__":
    unittest.main()
