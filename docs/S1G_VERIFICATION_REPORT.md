# S1-G Internal Verification Report

Pre-live-lab hardening and cross-layer verification for CyberOps Foundation Sprint 1 (S1-A through S1-F). **No live network scans** were performed in S1-G.

## Sprint 1 architecture & security boundaries

| Sprint | Surface | Non-negotiable boundary |
|--------|---------|-------------------------|
| S1-A | Authz → spawn, cancel, spool | Twin authz; path-confined spool; process-group cancel |
| S1-B | Nmap host engine | Typed schema; policy-method ↔ risk-tier; no live scans in CI |
| S1-C | Results engine | `observed`/`suspected` only; XXE-safe XML; vault SHA-256 |
| S1-D | MCP stdio | JSON-RPC tools only; no confirm/approve/shell; optional auth token |
| S1-E | Kali SSH | Host-key pin; allowlisted `/usr/bin/nmap`; confined XML fetch |
| S1-F | AI workflow | MCP-only agent boundary; `ai_triage.authoritative=false` |
| S1-G | Verification | Bounded stdio; static invariants; real-stdio E2E |

## Transport hardening (S1-G)

| Component | Change |
|-----------|--------|
| `mcp/protocol.py` | `read_bounded_stdio_line()` — hard cap `MAX_JSONRPC_LINE_BYTES`, drain on overflow |
| `mcp/server.py` `serve_stdio()` | Uses bounded read; oversized → `INVALID_REQUEST`, loop continues |
| `workflow/mcp_client.py` `_exchange()` | Same bounded read; oversized → `McpClientError` |

## Static security scan (`cyberops_foundation/`)

Executed by `tests/test_s1g_internal_verification.py::StaticSecurityInvariants`:

| Check | Result |
|-------|--------|
| `shell=True` | **0** violations |
| Active `StrictHostKeyChecking=no` / `accept-new` (non-denylist) | **0** violations |
| `yaml.load(` (must use `safe_load`) | **0** violations |
| `eval(` / `exec(` | **0** violations |
| Forbidden MCP tools in `TOOL_SPECS` | **0** violations |

## Cross-layer invariant results

| Invariant | Result |
|-----------|--------|
| Unauthenticated `tools/call` → `-32001` (`AUTH_REQUIRED`) | Pass |
| Oversized JSON-RPC line → clean error; next request on same stdio succeeds | Pass |
| `GovernedAssessmentWorkflow` over real `python -m cyberops_foundation.mcp` stdio | Pass (`status=completed`) |
| Findings only `observed` / `suspected` (0 `confirmed` / `validated`) | Pass |
| Evidence vault SHA-256 matches object file on disk | Pass |
| `ai_triage.authoritative is False` and `cannot_confirm_findings is True` | Pass |
| `auth_token` absent from `WorkflowResult` and `audit_events` | Pass |
| Out-of-scope `8.8.8.8` refused on `local` and `kali` (0 scans) | Pass |
| `passive_recon` + `-sT` refused on `local` and `kali` | Pass |

## S1-H readiness checklist

- [x] Full unittest suite green (offline)
- [x] MCP stdio bounded against oversized lines
- [x] MCP client parses responses (`parse_response_line`) and bounds reads
- [x] Static scan: no shell=True / unsafe YAML / eval/exec / host-key disable
- [x] Fact-vs-AI boundary verified end-to-end over real stdio
- [x] Local + Kali refusal paths verified (stubs only)
- [ ] **S1-H:** Independent audit review of threat model + code
- [ ] **S1-H:** Owner-authorized live lab scans only (never in CI)
- [ ] **S1-H:** Confirm Kali host-key pin matches production lab known_hosts
- [ ] **S1-H:** Operator ceremony path for finding confirmation (out of MCP)

## Explicit non-goals retained

- No HexStrike wiring
- No live external/lab scans in S1-G
- No MCP tools that confirm findings or create approvals
