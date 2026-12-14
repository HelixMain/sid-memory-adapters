# sid-memory-adapters — authorisation map (§13)

**This repo has no auth boundary.** There is no HTTP surface, no token, no
registry document and no session: the isolation primitive is the per-(owner,
agent) key derived inside `KeyBoundary`. The map below is therefore one row per
*key* boundary, not per route.

| # | Entry point | File:line | Check performed | Test |
|---|---|---|---|---|
| 1 | `KeyBoundary.__init__` | `src/sid_memory_adapters/keys.py:27`, check at `:36` | a root secret shorter than 32 bytes is refused; the root never enters a document, a store file or a log | `test_keys.py` |
| 2 | `KeyBoundary.namespace_key` | `src/sid_memory_adapters/keys.py:51` (`ns_id` at `:46`) | HMAC-SHA256 derivation bound to `(owner, agent, ns_id)`; two gatekeepers never derive the same key for the same ids | `test_cross_tenant.py` "two gatekeepers never derive the same namespace key" |
| 3 | `MinipaeMemoryProvider._full_slug` | `src/sid_memory_adapters/minipae_adapter.py:145` | a slug outside the caller's namespace is refused (`StoreError: cross-namespace slug refused`), not silently answered | "another owner cannot read through its own handle" |
| 4 | `open_seal` | `src/sid_memory_adapters/seal.py:45` | AES-256-GCM with the namespace as AAD: a blob sealed for one tenant does not open under another's key *or* under another namespace's context | "a blob sealed for one tenant does not open under another" |
| 5 | `MinipaeMemoryProvider.get` / `put` | `src/sid_memory_adapters/minipae_adapter.py:247` | every read/write goes through the derived key; a wrong key is a `SealError`, never plaintext | `test_adapter_draft.py` |

| 6 | `MinipaeMemoryProvider.get/put/tombstone/create_namespace` | `src/sid_memory_adapters/minipae_adapter.py` `_allow`/`_refuse`, `audit.py` | one append per decision (`memory.read.allowed`, `memory.read.refused`, ...) with agent as `sid` and owner as `tenant`; unwritable log refuses the operation | `tests/test_audit.py` "an unwritable log refuses the operation" |
| 7 | listing | `python3 -m sid_memory_adapters.audit <path>` | owner-only: local file read, no write verb | "the module CLI prints the log" |

## Rotation

No token exists here, so there is no overlap window to declare. Rotating the
root secret is a gatekeeper act that re-derives every namespace key; the
recovery contract for that belongs to the birth/recovery flow (§26), not to this
module, and is not simulated here.

## Unauthenticated by absence (named, not invented)

- **No token, no route, no tenant id.** Tenancy is expressed as
  `(owner_id, agent_id)` and enforced cryptographically, not by a check this
  repo could forget to call.
- **No consent promotion.** Promoting memory to the public hive is not
  implemented in this module; when it lands it needs a consent receipt, and
  `sid-asset-gateway`'s consent gate is the shape to copy.
- **Root-secret custody is out of scope.** Who holds the root and how it is
  released for a session is the gatekeeper's boundary, not this library's.
