-- S1-A: cancellation columns, rate-limit buckets, spool retention audit

ALTER TABLE execution_jobs ADD COLUMN cancel_requested_at TEXT;
ALTER TABLE execution_jobs ADD COLUMN cancel_outcome TEXT;
ALTER TABLE execution_jobs ADD COLUMN cancelled_at TEXT;

CREATE TABLE IF NOT EXISTS execution_rate_buckets (
    engagement_id TEXT NOT NULL,
    bucket_epoch INTEGER NOT NULL,
    reservation_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (engagement_id, bucket_epoch)
);

CREATE TABLE IF NOT EXISTS spool_cleanup_audit (
    cleanup_id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL,
    spool_path_rel TEXT NOT NULL,
    reason TEXT NOT NULL,
    cleaned_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_execution_jobs_finalized
    ON execution_jobs(finalized_at);
