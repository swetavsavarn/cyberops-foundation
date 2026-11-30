# S1-A Foundation Hardening — Status

**Date:** 2026-11-30 (remediation pass)  
**Repo:** `~/VMs/cyberops-foundation`  
**Awaiting:** Independent re-review and explicit owner approval to close S1-A (do not start S1-B).  
**Closure claim:** Not approved — remediation only.

## Remediation (post FAIL audit)

| Finding | Status | Fix |
|---------|--------|-----|
| Cancellation may leave descendants alive | **Remediated** | Capture child pgid; SIGTERM → bounded grace → SIGKILL to process group even if direct child exited; verify with `killpg(…, 0)` |
| Spool TTL cleanup lacks path confinement | **Remediated** | `resolve_confined_spool_dir()` enforces exact `spool/execution/<eid>`, rejects absolute/`..`/symlink escape/cross-execution; fail-closed audit |

### New regression tests

| Test | Proves |
|------|--------|
| `TestCancellation.test_cancel_kills_sigterm_ignoring_descendant` | Real same-pgid descendant ignores SIGTERM; cancel escalates SIGKILL; descendant gone; job `cancelled` |
| `TestSpoolRetention.test_ttl_rejects_traversal_absolute_symlink_and_cross_execution` | `../`, absolute, symlink escape, other-execution path rejected; outside/root preserved; valid path still cleans |
| `TestSpoolRetention.test_ttl_cleanup_retry_after_partial_failure` | Interrupted cleanup marker + leftover still cleaned; retry idempotent |
| `TestSpoolRetention.test_ttl_never_deletes_spool_root_or_parent` | Paths targeting spool root/parent refused |

## Task status (prior + remediation)

| ID | Area | Status |
|----|------|--------|
| A1.1–A1.4 | Authz / trust / env / IPC | Done (prior) |
| A2.1–A2.3 | State / concurrency / recovery | Done (prior) |
| A2.4 | Timeout + cancellation | Done + **pgid SIGKILL escalation remediation** |
| A2.5 | Spool TTL cleanup | Done + **path confinement remediation** |
| A3–A6 | Rate limits / vault docs / suite | Done (prior) |

## Verification

```bash
/opt/homebrew/bin/python3.12 -m venv /tmp/s1a-audit-venv
/tmp/s1a-audit-venv/bin/pip install PyYAML
cd ~/VMs/cyberops-foundation
PYTHONPATH=. /tmp/s1a-audit-venv/bin/python -m unittest discover -s tests -v
```

| Metric | Value |
|--------|-------|
| Ran | **194** |
| Failures | **0** |
| Errors | **0** |
| Skips | **0** |
| Wall time | **30.110s** |

Focused remediation:

```bash
PYTHONPATH=. /tmp/s1a-audit-venv/bin/python -m unittest \
  tests.test_s1a_hardening.TestCancellation.test_cancel_kills_sigterm_ignoring_descendant \
  tests.test_s1a_hardening.TestSpoolRetention -v
```

Focused result: **6 ran, 0 failed** (~5.3s).

## Remaining limitations (not silent acceptance of the closed findings)

1. OS-level TOCTOU between last executable hash and `execve` (unchanged).
2. EvidenceVault path attributes readable after close (owner-accepted same-process honesty).
3. FS vs SQLite key-catalog not one atomic transaction.
4. No cgroup CPU/memory enforcement.
5. Process start identity best-effort on macOS via libproc.
6. Descendants that **leave** the child’s process group (new session) are outside cancel pgid scope by design.

## Exit criteria checklist

1–8. Implementation/tests/docs for agreed S1-A scope + remediations — see above  
9. Independent source re-review — **pending**  
10. User approves S1-A closure — **pending**
