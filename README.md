# sid-memory-adapters

Memory-provider interface and minipae-model adapter for SID (handoff §26,
charter §6; spec §4.5).

**Authority split:** SID is authoritative for identity and permissions; the
memory provider is authoritative for memory. Memory contents never enter a
SID document — only a *sealed locator* (`sidmem/v1:...`) and a *Merkle root
commitment* (`namespace_root`) do.

## Layout

| Module | What it does |
|---|---|
| `interface` | `MemoryProvider` ABC + `Namespace`, `EngramPointer`, `MemoryRoot`, `SealedLocator` refs |
| `keys` | `KeyBoundary` — HMAC-SHA256 per-owner/per-agent key derivation; root secret never serialised |
| `seal` | AES-256-GCM sealing (`sidmem/v1:<nonce>.<ciphertext>`), fail-closed |
| `merkle` | deterministic Merkle root over the engram index (spec §4.5 `namespace_root`) |
| `slug` | minipae slug grammar (`mem/sid/<16-hex ns_id>` namespaces) |
| `minipae_adapter` | `MinipaeMemoryProvider` — the birth-flow provider over engram storage |
| `sid_draft` | `SidDraft` — birth step 5: the §4.5 memory block of a draft SID |

`minipae` (the library) is deliberately **not** a dependency: its source has
no LICENSE file (open decision 5), so it is read as reference only — see
[docs/MINIPAE-REFERENCE.md](docs/MINIPAE-REFERENCE.md). The adapter talks to
any NipaeClient-shaped store (`set`/`get`/`list`); when the real `minipae`
module is importable its `validate_slug`/`d_tag` are reused so addressing
matches the wire byte-for-byte, else identical local formulas are used.
`cryptography` (AES-256-GCM) is the only runtime dependency.

## Birth flow (§26, steps 1–5)

```python
from sid_memory_adapters import (
    AgentRef, KeyBoundary, MinipaeMemoryProvider, OwnerRef, SidDraft,
    generate_root_secret,
)

provider = MinipaeMemoryProvider(KeyBoundary(generate_root_secret()))
draft = SidDraft.birth(
    provider,
    OwnerRef("owner-1"),
    AgentRef("sid_oracle-7"),
    seed={"profile/name": "Oracle"},
)
draft.memory_block()
# {"locator": "sidmem/v1:...", "namespace_root": "<64-hex>", ...}
```

1. derive namespace id + keys from the boundary (nothing stored);
2. namespace slug `mem/sid/<ns_id>` (one per owner×agent);
3. seed engrams written sealed under that slug;
4. initial `namespace_root` commitment;
5. sealed locator for the draft — opaque without the boundary key.

Routine writes go through `provider.put/get/tombstone` and never require a
new SID version. Bulk import: `provider.put_many(ns, {...})` validates
every slug/value before writing anything (invalid batches write nothing),
then writes sequentially fail-closed; re-running is idempotent. Anchor
export: `provider.anchor_export(ns)` returns `{namespace_root, ns_id,
count, entries}` — the §4.5 root the certificate commits to plus the
slug -> {d_tag, content_hash} recovery manifest (no plaintext, no keys).
Anchors sign this root; a minipae calendar proof is never a certificate
`time.ots_proof`. Changing the *draft's* memory block after birth requires
`draft.authorized_update()`; otherwise mutators raise `UnauthorizedUpdate`.

## Run the tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Boundaries

- No key material, memory contents or raw locators in SID documents/logs.
- Cross-namespace writes are refused (`StoreError`), fail-closed.
- No network access in tests: the offline `InMemoryEngramStore` stands in
  for relays; production passes a real `minipae.NipaeClient`.
