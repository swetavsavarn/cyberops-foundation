-- Phase 4E-2B host execution jobs

CREATE TABLE IF NOT EXISTS execution_jobs (
    execution_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    client_request_id TEXT NOT NULL,

    state TEXT NOT NULL,
    process_status TEXT NOT NULL,
    capture_status TEXT NOT NULL,
    artifact_status TEXT NOT NULL,
    evidence_status TEXT NOT NULL,
    audit_status TEXT NOT NULL,
    overall_result TEXT NOT NULL,

    tool_id TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    adapter_version TEXT NOT NULL,
    tool_version_resolved TEXT NOT NULL,
    executable_abs_path TEXT NOT NULL,
    executable_realpath TEXT NOT NULL,
    executable_content_sha256 TEXT NOT NULL,
    runner_id TEXT NOT NULL,
    runner_endpoint_fingerprint TEXT NOT NULL,
    env_profile_id TEXT NOT NULL,
    env_profile_fingerprint TEXT NOT NULL,
    cwd_policy_json TEXT NOT NULL,
    policy_method TEXT NOT NULL,
    target_json TEXT NOT NULL,
    http_method TEXT,
    args_canonical_json TEXT NOT NULL,
    evidence_requirements_json TEXT NOT NULL,
    capture_limits_json TEXT NOT NULL,
    timeout_seconds INTEGER NOT NULL,
    invocation_digest TEXT NOT NULL,
    action_fingerprint TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    approval_id TEXT,
    argv_redacted_json TEXT NOT NULL,

    python_abs TEXT NOT NULL,
    python_realpath TEXT NOT NULL,
    python_identity TEXT NOT NULL,
    supervisor_module TEXT NOT NULL,
    supervisor_import_path TEXT NOT NULL,
    supervisor_content_sha256 TEXT NOT NULL,

    decision_id_accept TEXT,
    decision_id_spawn TEXT,
    exit_code INTEGER,
    pid INTEGER,
    pgid INTEGER,
    error_summary TEXT,
    refusal_reason TEXT,
    spool_path_rel TEXT,
    process_marker TEXT,
    supervisor_run_token TEXT,
    capture_truncated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finalized_at TEXT,

    UNIQUE(engagement_id, client_request_id)
);

CREATE INDEX IF NOT EXISTS idx_execution_jobs_engagement_state
    ON execution_jobs(engagement_id, state);
CREATE INDEX IF NOT EXISTS idx_execution_jobs_marker
    ON execution_jobs(process_marker);
