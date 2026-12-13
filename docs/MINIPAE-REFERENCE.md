# MINIPAE-REFERENCE — the local minipae API this adapter codes against

Reference only. The minipae source has **no LICENSE file** (open decision
5), so it is read as a specification, not imported as a dependency and not
copied. This adapter is implemented fresh against the contract below;
`cryptography` (AES-256-GCM) is its only third-party dependency. The
authoritative sources in the local checkout (`business/repos/minipae`) are
`minipae.py` and `NAMESPACES.md`.

## Wire model (NIP-AE)

- Engrams are kind **30174** addressable events (`KIND_AGENT_ENGRAM`),
  author = agent pubkey, owner in a `p` tag; content is NIP-44 ciphertext
  under the agent↔owner conversation key.
- Signing lives in minipae: `pubkey_from_secret(seckey)`,
  `schnorr_sign(msg32, seckey, aux)`, `schnorr_verify(msg32, pub, sig)`
  (BIP-340). This adapter never signs and never sees agent keys — its keys
  come from the SID `KeyBoundary`, a separate derivation.

## Slugs

- Grammar (`validate_slug` in `minipae.py`, mirrored in `slug.py`):
  `core` or `mem/[...]`; segments `[a-z0-9_-]`, segment ≤64 bytes, whole
  slug ≤255 bytes; capitals/diacritics rejected (normalize into content,
  never into the address).
- A namespace is the **first path segment after `mem/`**; adapters own
  everything under their namespace and may not write across namespaces.
  SID's namespace: `mem/sid/<16-hex ns_id>`.
- `d_tag = lower_hex(HMAC-SHA256(K, "agent-memory/v1/d-tag" || 0x00 || slug))`
  where K is the conversation/namespace key. The same slug under a
  different key addresses a different engram — that is the isolation
  primitive. `minipae_adapter._d_tag` reuses `minipae.d_tag` when the
  module is importable and otherwise applies this identical formula.

## Client shape the adapter consumes

`minipae.NipaeClient` (duck-typed; construction reads `NIPAE_NSEC` /
`NIPAE_OWNER` / `NIPAE_RELAY(S)` from the environment):

| Method | Contract |
|---|---|
| `set(slug, value) -> bool` | publish one engram; invalid slug raises `ValueError` |
| `get(slug) -> str \| None` | current head value; `None` when absent or tombstoned |
| `list(prefix=None) -> dict[str, str]` | all live heads, optionally prefix-filtered |
| `batch_set(entries) -> list[bool]` | per-entry publish, failures reported not raised |

A tombstone is an engram body `{"slug": ..., "value": null}` (the CLI's
`rm`); `select_heads` then reports the value as `None`. The adapter's
store protocol mirrors `set`/`get`/`list` (+ optional `delete`), so a
`NipaeClient`, the offline `InMemoryEngramStore`, or any compatible store
can be dropped in.

## What this adapter stores

Values reach the store **sealed** (AES-256-GCM under the per-namespace
boundary key, AAD = full slug), so relays hold opaque blobs even though
minipae already encrypts content agent↔owner. Defense in depth: the SID
boundary key and the minipae conversation key are different keys for
different jobs, and neither is derivable from the other.
