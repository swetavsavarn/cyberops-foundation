# MCP Integration (S1-D)

Governed Model Context Protocol server for CyberOps Foundation (`cyberops_foundation.mcp`).

## Architecture

- **Transport:** JSON-RPC 2.0 over stdio (line-delimited). Max 1 MiB per line.
- **Server:** `FoundationMcpServer(store, router, results_engine=..., auth_token=...)`.
- **Authority:** Every mutating tool delegates to `ExecutionRouter` / `FoundationStore` / `ResultsEngine`. MCP never re-implements authz.

## Trust boundaries

| Rule | Enforcement |
|------|-------------|
| No authz bypass | `nmap_scan_submit` → `ExecutionRouter.submit()` only |
| No generic shell | Tool registry is a strict allowlist; `run_command`/`shell` forbidden |
| No AI self-approval | No tools to create approvals, confirm findings, edit scope, or rotate keys |
| Path confinement | `nmap_results_ingest` / `report_generate` resolve `work/nmap.xml` only via `resolve_confined_spool_dir()` |
| Fact vs AI | Ingested findings remain `observed`/`suspected` |

## Tool catalog

1. `scope_check_preview` — pure `evaluate()` preview; response always `"authorizing": false`
2. `nmap_scan_submit` — typed Nmap `ExecutionIntent`
3. `execution_status` — sanitized job row (no `supervisor_run_token`)
4. `execution_cancel` — `ExecutionRouter.cancel()`
5. `nmap_results_ingest` — confined spool XML → `ResultsEngine`
6. `findings_list` — read-only finding query
7. `report_generate` — JSON or Markdown via `reporter.py`

## Authentication

Optional shared secret: constructor `auth_token`, config `auth_token`, or `CYBEROPS_MCP_AUTH_TOKEN`.

When configured, every `tools/call` must present `_meta.auth_token` (constant-time compare). Missing/wrong → fail closed. Token is stripped before audit logs and tool arguments.

## CLI

```bash
PYTHONPATH=. python3 -m cyberops_foundation.mcp.server \
  --store-root /path/to/store \
  --config-json /path/to/execution_config.json
```

Stdout is protocol-only — never print debug text to stdout.

## Why HexStrike is NOT wired

HexStrike is an external offensive tooling surface. S1-D exposes **Foundation-governed** primitives only. Direct HexStrike/MCP bridging would bypass owner scope, approvals, and rate limits — deferred until a future sprint with explicit owner policy binding (not S1-D/S1-E scope as specified).
