# cyberops-foundation (Phase 4E-0 → 4E-2B / S1-A)

Local-first data foundation, Deterministic Scope Engine (DSE), and host-local execution:

- Versioned Finding schema + Evidence Vault + Approval records
- User-configured scope packs (YAML/JSON) → `ALLOW` | `DENY` | `REQUIRE_EXPLICIT_APPROVAL`
- No LLM authorization decisions; AI must not alter scope
- Internal `ExecutionRouter` for host-local tool runs (Nmap `-sn` adapter only in this stage)

Separate from HexStrike (MCP/tools unchanged).

## Layout

```text
~/VMs/cyberops-foundation/     # source
<root>/
  db/foundation.sqlite3
  evidence/objects/...
  keys/hmac/<key_id>.key
  keys/hmac/current
  spool/execution/<execution_id>/
```

## Tests

```bash
cd ~/VMs/cyberops-foundation
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

S1-A focused suite: `tests/test_s1a_hardening.py` (no network scans / no live lab).

## Docs

- [docs/EXECUTION.md](docs/EXECUTION.md) — ExecutionRouter states, authz, cancel, rate limits, spool TTL
- [docs/CONFIRMATION_BOUNDARY.md](docs/CONFIRMATION_BOUNDARY.md)
- [docs/KEY_LIFECYCLE.md](docs/KEY_LIFECYCLE.md)
- [docs/FINDING_LIFECYCLE_REVIEW.md](docs/FINDING_LIFECYCLE_REVIEW.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [examples/scope/example-engagement.yaml](examples/scope/example-engagement.yaml)

## Migrations

| Version | Purpose |
|---------|---------|
| 001–003 | Foundation / scope / approvals |
| 004 | `execution_jobs` |
| 005 | `argv_canonical_json` rename |
| 006 | Cancel columns, RPS buckets, spool cleanup audit |

Upgrade: open an existing store root; migrations apply automatically on `FoundationStore` init.

## Trusted execution config

`ExecutionConfig` requires absolute `python_executable`, absolute tool paths, and non-empty realpath-canonical `trusted_owner_writable_prefixes`. See [docs/EXECUTION.md](docs/EXECUTION.md).

## Non-goals (not implemented here)

- Nmap feature expansion beyond `-sn`
- Kali SSH bridge
- MCP / HexStrike source changes
- AI workflow orchestration
- Linux cgroup CPU/memory enforcement
