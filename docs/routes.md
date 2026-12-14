# Route decision: memory embeddings (2026-12-14)

Licences do not block this repo's build/tests; paperwork is Bino's.

- **Free/local default**: BGE-M3 embeddings + pgvector, registry-swappable
  with model/dims pinned per registry entry (charter §6). This repo is
  the provider interface + minipae-model adapter; the embedding model
  itself is selected by the caller's registry, never hardcoded here.
- **Premium override**: a hosted embedding provider may be declared in
  the same registry slot (`enabled: false` until configured, credential
  as a vault reference only, never a key in code/docs/logs). Swapping
  changes retrieval ranking only — namespaces, seals and consent gates
  are unchanged.
- Refusals stay named (§13 `docs/authz.md`): foreign namespace slugs and
  unwritable audit logs refuse by name; no route here resolves a literal
  credential.
