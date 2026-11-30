# HMAC Key Lifecycle

## Layout

```text
<root>/keys/hmac/<key_id>.key   # mode 0600
<root>/keys/hmac/current        # pointer to current key_id
<root>/keys/hmac/<key_id>.revoked  # present if revoked
```

## Public store APIs (ordinary callers)

| Operation | Behavior |
|-----------|----------|
| `initialize_keys()` | Explicit only; returns `KeyCatalogResult` (`meta` + `catalog_outcome`) |
| `get_current_key_meta()` / `get_key_meta(id)` | Metadata only — never key bytes |
| `rotate_keys()` | Returns `KeyCatalogResult`; retain old files for historical verify |
| `revoke_key(id)` | Sidecar + catalog; returns `committed` \| `recovered` |
| `recover_key_from_backup(...)` | Privileged restore; returns `KeyCatalogResult` |

`KeyCatalogResult.catalog_outcome`:

- `committed` — SQLite catalog transaction succeeded
- `recovered` — SQLite write failed; catalog reconciled to filesystem. **Not** an ordinary DB commit. Proxies `key_id` / status from `meta` for compatibility.

Unrecoverable reconciliation → store is **closed** and `KeyLifecycleError` is raised.

### KeyMeta compatibility (intentional return-type change)

| API | Previous (conceptual) | Current |
|-----|----------------------|---------|
| `initialize_keys` / `rotate_keys` / `recover_key_from_backup` | `KeyMeta`-like | **`KeyCatalogResult`** (`meta` + `catalog_outcome`) |
| `revoke_key` | no outcome | **`CatalogOutcome`** (`"committed"` \| `"recovered"`) |

**Preserved for ordinary attribute access:** `KeyCatalogResult` proxies `key_id`, `path_rel`, `status`, `created_at`, `revoked_at` from `.meta` (e.g. `result.key_id` still works).

**Not preserved (callers must adapt):**

- `isinstance(result, KeyMeta)` is **False** (not a subclass)
- `dataclasses.asdict(result)` is nested (`meta`, `catalog_outcome`), not a flat KeyMeta dict
- Equality is by `(meta, catalog_outcome)`; a recovered result is not equal to a committed one with the same meta
- Outcome semantics are **not** collapsed to imitate a bare `KeyMeta` — `recovered` must be handled explicitly

Repository consumers (tests + docs) use `.key_id` / status attributes and remain compatible. No public code required `isinstance(..., KeyMeta)` on these returns.

Raw loaders (`KeyLifecycle._load_*`) and `ApprovalStore` construction are package-internal. Underscore names are **not** isolation from hostile in-process code or key-file access.

## Recovery gates (misuse controls, not authentication)

`recover_key_from_backup` requires:

1. `confirm=True` (keyword-only literal)
2. `CYBEROPS_ALLOW_KEY_RECOVERY=1`

These reduce accidental/misuse recovery in honest same-process callers. They are **not** authentication against hostile in-process code that can set environment variables or call internals directly.

Operator identity on recovery is a **claim** (`operator_claim`), not proof of authenticated identity.

## Failure-safety

- Key and `current` pointer writes use temp file + `fsync` + `os.replace`
- Failed writes attempt to remove leftover `.tmp` files
- `initialize_keys` / `rotate_keys` / `revoke_key` / `recover_key_from_backup` hold `FoundationStore._lock` across filesystem mutation, DB status update, and approval-cache invalidation
- Confirmation persistence re-checks under the same lock that `key_id_at_issue` is still the **current** non-revoked key (rotation during an unlocked ceremony fails closed; no stale event is stored)
- The interactive ceremony itself does **not** hold the store lock (avoids blocking rotate/revoke on operator I/O)
- Revoked current keys cannot sign; historical approvals signed with a non-revoked (possibly retired) key remain verifiable until that key is revoked

## Storage-root exclusivity (enforced)

Only one live `FoundationStore` may own a storage root.

- Mechanism: POSIX advisory `fcntl.flock(LOCK_EX | LOCK_NB)` on `<root>/.foundation.lock`
- Acquired in the constructor **before** opening SQLite or mutating keys
- Lock fd is marked **close-on-exec / non-inheritable** explicitly (`FD_CLOEXEC` + `os.set_inheritable(False)`)
- Second instance (same process or another process) raises `StoreOwnershipError`
- Released on `close()`, context-manager exit, constructor failure, process exit, or crash (OS drops the fd)
- The lock file is **not** unlinked as a substitute for unlocking
- Platforms: macOS and Linux. Windows is unsupported (`StoreOwnershipError`)
- Advisory: a process that never calls `FoundationStore` can still read/write files. This is not a mandatory kernel ACL.

Within the owner, `threading.RLock` serializes that instance’s SQLite connection. Nested calls use `RLock`.

## Closed-state contract

After `close()` or a failed constructor abort:

- `_closed` is true; `_keys` and `_conn` are cleared
- Every public store API raises `StoreClosedError` (not a silent no-op)
- `__enter__` rejects an already-closed store
- Key files cannot be mutated through the closed object
- `close()` is idempotent

### EvidenceVault lifecycle

`FoundationStore` owns a `VaultLifecycle` gate injected into `store.vault`.

- Closing the store **seals the gate**; the same `EvidenceVault` instance remains on `store.vault` (not set to `None`)
- **All public instance methods** on that vault — including references obtained before close — raise **`StoreClosedError`** (reads and writes). Path attributes (`root`, `objects`, `tmp`) stay readable; they are not a mutation API
- Static helpers (`sha256_bytes`, `sha256_file`) are pure and unaffected
- A later `FoundationStore` on the same root creates a **new** vault + open gate; the stale vault remains sealed and cannot mutate the new owner's evidence
- Direct filesystem writes via path attributes remain outside this contract (same-process honesty / advisory FS)

## Startup key validation

Before the store is usable, `current` must:

1. Be non-empty and a safe `key_id`
2. Name an existing `.key` file with **≥ 32** raw bytes
3. Not be revoked

Corrupt/truncated/empty/malformed material → constructor `KeyLifecycleError`; flock released; no silent key regeneration.

## Filesystem vs catalog (not one atomic transaction)

Signing current key = filesystem `keys/hmac/current` + valid key file + not revoked.

`hmac_keys` is a catalog. On open, sync demotes extra `active` rows and inserts FS current if missing. Catalog-only keys are never promoted.

Init/rotate/revoke/recover: **filesystem first**, then SQLite. Callers surface `_apply_hmac_catalog` via `KeyCatalogResult` / `CatalogOutcome` (never silent).

| Result | Meaning |
|--------|---------|
| `committed` | SQLite transaction succeeded |
| `recovered` | SQLite failed; catalog reconciled to FS. Audited as `key_catalog_recovered` |
| unrecoverable | Store closed; `KeyLifecycleError` |

Public store methods that need an open store are guarded with `@_require_open` → `StoreClosedError`. After `close()`, `_keys` is cleared as defense-in-depth; the guard is authoritative. Vault methods use the shared `VaultLifecycle` gate (see above).

## Limitation

Local HMAC is **not** multi-user identity or non-repudiation. OS account compromise or key-file theft implies forge capability. Public APIs must never return key bytes via properties, logs, exceptions, audit records, or helpers.
