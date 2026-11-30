# Threat Model — CyberOps Foundation 4E-1 / S1-A

| Threat | Posture | Residual |
|--------|---------|----------|
| Caller MAC key + self-sealed grant → ALLOW | Public `evaluate()` never authorizes approvals | — |
| Forged VerifiedApproval / ApprovalGrant | Ignored by public evaluate; store path requires DB record | — |
| Stale grant after expiry/revoke | `evaluate_and_record` / `authorize_approval_for_request` re-verify persisted status | — |
| Fabricated ConfirmationEvent | Missing/invalid issuance MAC rejected; store owns challenge | In-process use of private seal + key files |
| Public confirmation sealing | `seal_confirmation_event` not a production API | Private `_seal_*` + key-file access |
| Challenge-response as “identity” | Documented as challenge confirmation only; `operator_claim` is a claim | No separate operator authentication |
| Accidental key recovery | `confirm=True` + `CYBEROPS_ALLOW_KEY_RECOVERY=1` misuse gates | Hostile in-process code can set env / call internals |
| Key byte exposure via public API | Meta-only returns; private signing helpers | Process memory / key files still hold material |
| Consumed confirmation reuse | Purpose-bound one-time consume in SQLite txn | Same-process DB abuse |
| Cross-purpose confirmation | Purpose isolation at consume | — |
| Test ceremony in prod | Env gate + `allow_test_event` | Mis-set env |
| Stolen HMAC key | 0600, rotate, revoke; cache invalidated; atomic writes | Local OS compromise |
| Rotate during confirmation ceremony | Persist under `_lock` requires issuance key still current; ceremony unlocked | — |
| Two FoundationStore writers on one root | POSIX `fcntl.flock` exclusive on `.foundation.lock`; CLOEXEC | Advisory only; non-store accessors; non-POSIX unsupported |
| FS vs hmac_keys catalog drift | Startup sync validates key material (≥32B); fail closed on corrupt/revoked/missing | FS+SQLite still not one atomic transaction |
| Use-after-close | `StoreClosedError` on store APIs; vault gate seals held `EvidenceVault` refs; `_keys` cleared | **Accepted residual:** Path attrs (`root`/`objects`/`tmp`) remain readable after close; direct filesystem writes outside vault methods; hostile attribute rebinding. Same-process honesty threat model — owner-accepted. |
| Silent key regen | Fail closed | Operator must initialize |
| Out-of-scope ALLOW | Fail-closed matching + governance | User-authored broad wildcards |
| Rate-limit bypass | `max_concurrency` and `requests_per_second` enforced at `ExecutionRouter` reservation | Intent cannot override; unsupported CPU/memory cgroups documented |
| Unapproved process spawn | Twin authz + READY bind + invocation digest + pre-spawn re-hash | **Accepted residual:** OS-level TOCTOU between last hash and `execve` under privileged local FS tampering |
| Symlink / prefix trust bypass | Realpath-canonical trusted prefixes; escape fails closed | — |
| Cancel wrong process / orphan descendants | Cancel bound to `execution_id` + run token; captured child pgid; SIGTERM then bounded SIGKILL to **process group** even if direct child exited; verified via `killpg(…, 0)` | Descendants that create a **new** session/group are outside pgid scope |
| Spool TTL path escape | Cleanup requires exact `spool/execution/<execution_id>`; realpath must stay under canonical spool parent; absolute/`..`/symlink/cross-execution rejected fail-closed with audit | — |
| Spool premature delete | TTL cleanup skips active + indeterminate; confined path only | — |
| Evidence integrity after crash | Atomic object writes + hash verify | Interrupted write leaves no committed object; catalog/FS not one atomic txn (accepted) |

Same-process honesty: Python types and underscore-prefixed members (`_keys`, `_load_key_material`, `_seal_confirmation_event`, `_approval_store`, `_sign_approval_body`) are implementation conventions, **not** cryptographic isolation. Hostile in-process code with attribute access or key-file read can still obtain material or forge seals. The ordinary package `__all__` surface does not export `ApprovalStore`, `KeyLifecycle`, or key-byte getters; submodule imports remain possible for same-process callers.

## EvidenceVault residuals (S1-A owner-accepted)

| Residual | Decision |
|----------|----------|
| Path attributes readable after close | **Accepted** — methods gated; paths are convenience refs |
| Retained vault object reference after store close | **Mitigated** — instance methods raise `StoreClosedError` |
| Direct filesystem mutation outside vault APIs | **Accepted** — same-process / OS attacker; not preventable in-app |
| FS vs SQLite key-catalog non-atomicity | **Accepted** — startup sync fail-closed; document operator recovery |
| Key rotation failure mid-write | **Mitigated** — atomic key file replace + catalog update under lock |

No known critical integrity failure is silently accepted without documentation above.

