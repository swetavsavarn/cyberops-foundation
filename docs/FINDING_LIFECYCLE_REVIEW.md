# Finding Lifecycle Compatibility (4E-0 → 4E-1)

## Fixes applied

- `upsert_finding` / ingest: only `observed` | `suspected`
- Refuse merge into `rejected` | `confirmed`
- `transition_finding` audited; `CONFIRMED` requires `confirmation_event_id`
- `reopen_finding`: `rejected` → `observed`
- Dedup still merges evidence IDs without overwrite

## Residual

- In-memory `transition_status()` remains for unit tests of the graph; persistence must use the store.
