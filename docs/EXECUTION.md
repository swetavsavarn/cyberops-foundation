# Host Execution (Phase 4E-2B / S1-A)

Internal `ExecutionRouter` orchestrates host-local tool runs. It is **not** exported in package `__all__`.

## Pipeline

1. Validate intent (no secret-bearing args).
2. Integrity-check trusted Python and tool executable (realpath + hash + trusted prefixes).
3. Build argv via tool adapter (Nmap host adapter: `-sn` only in this stage).
4. Compute `invocation_digest` and reserve a job row (`spawn_reserved`).
5. Enforce engagement concurrency ceiling and owner scope rate limits at reservation.
6. Twin authorization: accept gate, then final gate immediately before `SPAWN_PERMIT`.
7. Launch supervisor (`shell=False`); protocol on stdout; tool I/O on spool files.
8. Supervisor re-checks executable identity, then spawns the child in a new session.
9. Finalize exactly once via CAS state transitions.

## States

Active: `spawn_reserved` → `spawn_claimed` → `spawning` → `running` → `finalize_pending`

Terminal: `recorded_success` | `completed_with_warnings` | `failed` | `refused` | `indeterminate` | `abandoned` | `cancelled`

Invalid transitions raise `IllegalTransitionError`. Updates use compare-and-swap (`WHERE state IN (...)`).

## Authorization-to-spawn

- Final `evaluate_and_record` runs after READY and before `SPAWN_PERMIT`.
- READY must bind `execution_id`, `run_token`, executable realpath/hash, and argv.
- Persisted `invocation_digest` is re-checked before permit; supervisor also verifies digest when provided.
- Denied/expired authorization → `ABORT`; no child process.

### Residual OS-level TOCTOU

Between the last `inspect_file` hash and `execve`, a privileged local attacker can replace the inode contents on some filesystems. Application mitigations (re-hash immediately before spawn, realpath binding, argv0 check) shrink but do not eliminate this race. Threat model: same-host privileged tampering; out of scope for pure application controls.

## Trusted paths

- Prefixes are realpath-canonicalized; relative, empty, `/`, and overly broad prefixes are rejected.
- Executable realpath must lie under an explicit trusted prefix.
- Symlinks that escape the trusted prefix fail closed.
- Owner-writable executables require non-empty trusted prefixes.

## Environment

- Supervisor env is minimal (PATH, LANG, PYTHONPATH, optional TMPDIR/TZ).
- Child env is separately defined; `CYBEROPS_RUN_TOKEN` is never exported to the child.
- Protocol stdout is separate from tool stdout/stderr (spool `stdout.part` / `stderr.part`).

## Cancellation

- `ExecutionRouter.cancel(execution_id)` binds an exact job.
- Pre-spawn (`spawn_reserved`): transitions to `cancelled` without creating a child.
- During execution: writes `cancel.request` and sends `CANCEL` (run-token-bound) to the supervisor; supervisor SIGTERMs the process group, then SIGKILL if needed.
- After terminal: returns `already_terminal` — does not claim a kill occurred.
- Terminal `cancelled` is recorded only when cancellation is verified (pre-spawn abort or supervisor `cancelled=true`).

## Rate limits (enforced)

Owner scope fields enforced at reservation (intent cannot override):

| Field | Semantics |
|-------|-----------|
| `max_concurrency` | Max active jobs for the engagement; min(scope, `ExecutionConfig.max_active_per_engagement`) |
| `requests_per_second` | Max new reservations per UTC second bucket per engagement |

Missing limits → no RPS/concurrency scope cap beyond the config ceiling (default 1). Unsupported: CPU/memory cgroups (platform-specific; not implemented).

## Spool retention

- `ExecutionConfig.spool_ttl_days` (default 7).
- `cleanup_spools()` deletes spool dirs for eligible finalized jobs older than TTL.
- Retains: active jobs, `indeterminate`, and unresolved recovery data.
- Audited via `spool_cleanup_audit` + store audit events. Idempotent.

## Recovery

- Never invents exit codes or success.
- Uncertain outcomes → `indeterminate`.
- PID liveness uses best-effort macOS `libproc` start identity; PID reuse without matching start identity → indeterminate.

## Out of scope (later stages)

Nmap feature expansion, MCP, Kali SSH, AI workflow, HexStrike shell runners.
