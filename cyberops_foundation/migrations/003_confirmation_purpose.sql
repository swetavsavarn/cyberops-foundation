-- Purpose-bound confirmation events (Phase 4E-1 remediation)

ALTER TABLE confirmation_events ADD COLUMN purpose TEXT NOT NULL DEFAULT 'approval_creation';
ALTER TABLE confirmation_events ADD COLUMN subject_fingerprint TEXT NOT NULL DEFAULT '';
