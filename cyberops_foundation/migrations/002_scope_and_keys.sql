-- Phase 4E-1 scope configs, decisions, confirmation events, hmac key registry

CREATE TABLE IF NOT EXISTS scope_configs (
    config_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    config_version INTEGER NOT NULL,
    config_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    activated_at TEXT,
    deactivated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_scope_configs_engagement ON scope_configs(engagement_id);
CREATE INDEX IF NOT EXISTS idx_scope_configs_hash ON scope_configs(config_hash);
CREATE INDEX IF NOT EXISTS idx_scope_configs_status ON scope_configs(status);

CREATE TABLE IF NOT EXISTS scope_decisions (
    decision_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    evaluation_time TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hmac_keys (
    key_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    path_rel TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS confirmation_events (
    event_id TEXT PRIMARY KEY,
    nonce_hash TEXT NOT NULL,
    action_fingerprint TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    operator_claim TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    key_id_at_issue TEXT NOT NULL,
    status TEXT NOT NULL,
    consumed_at TEXT,
    approval_id TEXT,
    failure_reason TEXT,
    is_test_ceremony INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_confirmation_status ON confirmation_events(status);
