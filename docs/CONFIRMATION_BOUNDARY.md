# Confirmation & Approval Boundary (Phase 4E-1 / G1–G2)

## What this provides

- Store-owned challenge `CONFIRMED:<nonce>`; ceremony implements `prompt_confirmation` only and returns typed text
- Challenge-response confirms the **specific challenge** was entered — **not** authenticated human identity. `operator_claim` remains a claim unless a separate authentication mechanism exists
- Purpose-bound events: `approval_creation` vs `finding_confirmation`
- **Trusted issuance:** `FoundationStore.issue_confirmation_event` owns the nonce, verifies the typed response, rechecks expiry immediately before persistence (after the ceremony response), seals an issuance MAC with store-held HMAC material, then persists. Persist and consume re-verify that MAC
- **Trusted authorization:** `FoundationStore.evaluate_and_record` / `authorize_approval_for_request` verify the persisted approval (signature, key, expiry, revocation, action/scope) against explicit `evaluation_time`
- Public `evaluate()` performs **deterministic scope matching only** — it never ALLOWs based on caller-supplied grants, records, or MAC keys
- Test ceremony under `cyberops_foundation.testing` + `CYBEROPS_ALLOW_TEST_CONFIRMATION=1` only
- Public confirmation sealing removed (`seal_confirmation_event` is not a production API)

## What this does not provide

- Proof of operator identity (challenge-response ≠ authentication)
- Protection against hostile code already running in the same process with filesystem access to HMAC key files
- Multi-user identity or remote attestation
- Phishing resistance for the operator at the keyboard
- Cross-process concurrency guarantees beyond SQLite + in-process `RLock`

## Security boundary (honest)

| Boundary | Mechanism |
|----------|-----------|
| Ceremony → persist | Store owns challenge; private `_seal_confirmation_event`; expiry rechecked before persist; under `_lock`, issuance key must still be current (rotation mid-ceremony fails closed) |
| Same-process locking | Ceremony runs unlocked; rotate/revoke/init/recover and confirmation INSERT share `_lock` |
| Cross-process / second instance | Exclusive `fcntl.flock` on `<root>/.foundation.lock`; second live store raises `StoreOwnershipError` |
| Approval → ALLOW | Only store path verifies persisted `ApprovalRecord`; public `evaluate()` cannot authorize |
| Key material | Public APIs return `KeyMeta` only; no key bytes in returns, properties, logs, exceptions, or audit |
| Recovery / lifecycle | `confirm=True` + `CYBEROPS_ALLOW_KEY_RECOVERY=1` are misuse gates, not auth; atomic writes; cache invalidation on rotate/revoke/recover |

Same-process honesty: underscore-prefixed members and API privacy are implementation conventions, **not** cryptographic isolation. Key-file compromise or in-process hostile code can call `_load_key_material` / `_seal_*` or construct `ApprovalStore(key=...)` via submodule import and forge local seals. Ordinary package exports (`__all__`) do not include those constructors or key-byte getters.
