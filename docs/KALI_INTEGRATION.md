# Kali Integration (S1-E)

Governed Kali ARM64 SSH execution for CyberOps Foundation (`cyberops_foundation/execution/kali/`).

Authorized Nmap runs on the lab Kali VM (`192.168.64.2`) through a fail-closed SSH transport. There is **no** generic remote shell, **no** authz bypass, and **no** live network scans in unit tests.

## Architecture

| Component | Role |
|-----------|------|
| `KaliSshConfig` | Frozen, validated SSH + allowlist + artifact caps |
| `KaliSshTransport` | `shell=False` OpenSSH, allowlisted remote argv, confined XML fetch, cancel |
| `NmapKaliAdapter` (`nmap_kali`) | Same S1-B `parse_nmap_args` + policy-method risk-tier guard as host Nmap |
| `KaliExecutionCoordinator` | Scope/approval/`evaluate_and_record` → transport → spool `work/nmap.xml` |

```
ExecutionIntent(tool_id=nmap_kali)
        │
        ▼
NmapKaliAdapter.validate/build   ← identical S1-B schema gates
        │
        ▼
FoundationStore.evaluate_and_record  ← zero bypass
        │ ALLOW
        ▼
KaliSshTransport.run_allowlisted(/usr/bin/nmap …)
        │ fetch nmap.xml (capped)
        ▼
spool/execution/<id>/work/nmap.xml
        │
        ▼
ResultsEngine.ingest_nmap_xml()  ← S1-C observed/suspected only
```

## SSH hardening

Transport always invokes local OpenSSH (`/usr/bin/ssh` by default) with `subprocess` `shell=False` and:

- `BatchMode=yes`
- `StrictHostKeyChecking=yes` (never `no`, never `accept-new`)
- `IdentitiesOnly=yes`
- `UserKnownHostsFile=<explicit pinned file>`
- `-i <identity_file>` (absolute; must exist; not group/world-accessible)
- `ConnectTimeout`, `ServerAliveInterval=15`, `ServerAliveCountMax=3`
- `PasswordAuthentication=no`, `KbdInteractiveAuthentication=no`

Host, user, identity, known_hosts, and `ssh_executable` are validated fail-closed (`KaliConfigError`). Leading `-` hosts (e.g. `-oProxyCommand=…`) are rejected.

## Allowlist boundary

Remote execution only permits binaries in `allowed_remote_binaries` (default: `("/usr/bin/nmap",)`).

- `build_remote_command` rejects any other `remote_argv[0]` (`/bin/sh`, `/usr/bin/id`, …).
- Every remote argument is `shlex.quote()`d; no owner-supplied raw shell strings.
- `execution_id` must match `^[A-Za-z0-9._-]{1,64}$` so remote workdirs cannot escape `remote_work_base`.

There is no `run_command` / shell tool on this path.

## Artifact confinement

- Remote workdir: `<remote_work_base>/<execution_id>` (direct child only; `chmod 700`).
- Default Nmap XML: remote `nmap.xml` streamed via `ssh … -- cat -- <path>`.
- Local write: atomic replace into confined `spool/execution/<execution_id>/work/nmap.xml` after `realpath` parent check.
- `max_artifact_bytes` (default 100 MiB) — oversized streams are killed and rejected fail-closed.
- Remote workdir is always cleaned in a `finally` block after confinement re-check.

## Cancellation hygiene

- Remote PID recorded in `<workdir>/cyberops.pid`.
- `cancel_remote` / timeout path: `TERM` then `KILL` on PID and process group, then `rm -rf` confined workdir.
- Coordinator audits `kali_exec_cancelled` without leaking key material.

## Zero-bypass governance

`KaliExecutionCoordinator.submit`:

1. Adapter validation (incl. policy-method smuggling guard: e.g. `passive_recon` + `-sT` refused; `exploit` NSE under `active_web_scanning` refused).
2. Active scope + `evaluate_and_record` (same gate family as `ExecutionRouter`).
3. Out-of-scope / denied → `refused`, **0 SSH calls**.
4. On ALLOW only → allowlisted SSH run + audit (`kali_exec_started` / `finished` / `refused` / `cancelled`).
5. Audit details may include identity **basename** only — never private key paths or key material.

`health_check()` is operator-only (SSH reachability + `/usr/bin/nmap --version`) and is **not** invoked from `validate()` / `build()`.

## Testing

`tests/test_s1e_kali_integration.py` uses a local fake `ssh` stub. Automated tests must not open real SSH or scan live targets (live lab scans are S1-H).

## Explicit non-goals (S1-E)

- No live external/lab scans (S1-H).
- No `StrictHostKeyChecking=no` or password auth.
- No HexStrike wiring.
