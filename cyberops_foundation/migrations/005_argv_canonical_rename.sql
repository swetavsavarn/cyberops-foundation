-- Rename misleading argv_redacted_json to argv_canonical_json (secrets rejected upstream).
ALTER TABLE execution_jobs RENAME COLUMN argv_redacted_json TO argv_canonical_json;
