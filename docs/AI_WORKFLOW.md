# AI End-to-End Workflow (S1-F)

Governed assessment orchestration (`cyberops_foundation/workflow/`) that drives CyberOps Foundation **only** through the MCP JSON-RPC boundary.

## Architecture

```
GovernedAssessmentWorkflow
        │  McpJsonRpcClient (tools/call only)
        ▼
FoundationMcpServer
   ├─ scope_check_preview          → evaluate() preview (authorizing=false)
   ├─ nmap_scan_submit             → ExecutionRouter (local) | KaliExecutionCoordinator (kali)
   ├─ nmap_results_ingest          → ResultsEngine (confined work/nmap.xml)
   ├─ findings_list / report_generate
   └─ (no confirm / approve / shell tools)
        │
        ▼
DeterministicAiTriage → ai_triage envelope (authoritative=false)
```

## Local vs Kali routing

| `execution_target` | Backend | `tool_id` |
|--------------------|---------|-----------|
| `local` (default) | `ExecutionRouter.submit()` | `nmap` |
| `kali` | `KaliExecutionCoordinator.submit()` | `nmap_kali` |

Both write retrieved XML to confined `spool/execution/<execution_id>/work/nmap.xml`. Ingest never accepts arbitrary paths — only `resolve_confined_spool_dir()`.

If `execution_target=kali` and no `kali_coordinator` was configured on the MCP server → validation error (fail closed).

## Strict pipeline

1. `initialize` + `tools/list` — refuse if forbidden tools appear
2. `scope_check_preview`
   - `DENY` → `status=blocked_by_scope` (**0 scans**)
   - `REQUIRE_EXPLICIT_APPROVAL` without `approval_id` → `status=needs_owner_approval` (**0 scans**)
3. `nmap_scan_submit` — halt unless `overall_result=recorded_success`
4. `nmap_results_ingest`
5. `findings_list` — every new finding must be `observed` or `suspected`
6. `report_generate` (JSON + requested format)
7. `DeterministicAiTriage.analyze` — attach separated `ai_triage`

## Fact-vs-AI separation

| Layer | Authority |
|-------|-----------|
| `ResultsEngine` findings | Tool-observed facts (`observed` / `suspected`) + SHA-256 evidence |
| `ai_triage` | `authoritative: false`, `cannot_confirm_findings: true` |
| Operator ceremony | Only path to `confirmed` (not exposed via MCP/workflow) |

AI triage never mutates `Finding.status`, never executes commands, and never invents approvals.

## Fail-closed escalation

Out-of-scope, approval-required, policy-method smuggling (`passive_recon` + `-sT`), or Kali allowlist refusals stop the workflow cleanly with a structured `WorkflowResult` and **no follow-up scans**.

## Auth token isolation

Optional MCP `auth_token` is attached as `_meta.auth_token` on `tools/call` only. It must never appear in `WorkflowResult` or SQLite `audit_events` payloads.

## Explicit non-goals (S1-F)

- No live network scans (S1-H)
- No finding confirmation or approval creation tools
- No HexStrike wiring
