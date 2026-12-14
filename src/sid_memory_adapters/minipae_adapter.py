"""Minipae-model memory provider — a :class:`MemoryProvider` over engrams.

Implements the §26 birth flow against the local minipae wire model
(kind:30174 engrams, slug grammar in ``slug.py``, HMAC ``d``-tags):

1. derive the namespace id + sealing key from the authorized
   :class:`~sid_memory_adapters.keys.KeyBoundary` (never stored);
2. register the namespace slug ``mem/sid/<ns_id>``;
3. write the seed engrams (sealed) under that slug;
4. compute the initial Merkle root commitment (spec §4.5);
5. seal the locator for the SID draft (see ``sid_draft.py``).

Engram values are sealed with AES-256-GCM under the per-namespace key
before they reach the store, so the store only ever holds opaque blobs.
The store itself is duck-typed — any object with the minipae client's
``set(slug, value) -> bool`` / ``get(slug) -> str | None`` shape works
(``minipae.NipaeClient`` in production, :class:`InMemoryEngramStore`
offline). minipae the library is deliberately NOT a dependency (its
source has no LICENSE file — open decision 5; see
``docs/MINIPAE-REFERENCE.md``): when it happens to be importable we reuse
its ``validate_slug``/``d_tag`` so addressing matches the wire exactly,
and otherwise fall back to the identical local formulas.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping

from .interface import (
    AgentRef,
    EngramPointer,
    MemoryProvider,
    MemoryRoot,
    Namespace,
    OwnerRef,
    SealedLocator,
)
from .keys import KeyBoundary
from .merkle import content_hash, leaf_hash, merkle_root
from .seal import SealError, open_seal, seal, unwrap_locator, wrap_locator
from .slug import namespace_slug, require_slug, validate_slug

SEALING_CLASS = "aesgcm-v1"
_LOCATOR_AAD_PREFIX = b"sidmem-locator/v1:"
# Same domain separator as minipae.d_tag (agent-memory/v1/d-tag), so the
# fallback path below produces byte-identical d-tags to the wire model.
_D_TAG_DOMAIN = b"agent-memory/v1/d-tag"


class StoreError(RuntimeError):
    """Fail-closed store failure: bad slug, cross-namespace write, a store
    that refuses a write, or a sealed blob that will not open."""


def _d_tag(slug: str, key: bytes) -> str:
    try:  # prefer the wire implementation when minipae is importable
        import minipae  # type: ignore[import-not-found]

        return minipae.d_tag(slug, key)
    except Exception:  # noqa: BLE001 - identical local formula
        return hmac.new(key, _D_TAG_DOMAIN + b"\x00" + slug.encode("utf-8"),
                        hashlib.sha256).hexdigest()


def _valid_slug(slug: str) -> bool:
    try:
        import minipae  # type: ignore[import-not-found]

        return bool(minipae.validate_slug(slug))
    except Exception:  # noqa: BLE001
        return validate_slug(slug)


class InMemoryEngramStore:
    """Offline in-process store with the NipaeClient set/get/list shape.

    Holds sealed blobs keyed by slug; ``None`` values are tombstones.
    """

    def __init__(self) -> None:
        self._data: dict[str, str | None] = {}

    def set(self, slug: str, value: str) -> bool:
        self._data[slug] = value
        return True

    def get(self, slug: str) -> str | None:
        return self._data.get(slug)

    def list(self, prefix: str | None = None) -> dict[str, str]:
        return {
            slug: value
            for slug, value in self._data.items()
            if value is not None and (prefix is None or slug.startswith(prefix))
        }

    def delete(self, slug: str) -> bool:
        self._data[slug] = None
        return True


class MinipaeMemoryProvider(MemoryProvider):
    """MemoryProvider backed by engram-shaped storage.

    ``boundary`` is the gatekeeper-held :class:`KeyBoundary` for the
    session. ``client`` (preferred) is any NipaeClient-shaped object;
    ``store`` is the same idea under a generic name. With neither, an
    :class:`InMemoryEngramStore` is used (offline/dev/tests).
    """

    def __init__(
        self,
        boundary: KeyBoundary,
        *,
        client: object | None = None,
        store: object | None = None,
        audit: object | None = None,
    ) -> None:
        self._boundary = boundary
        # Optional append-only decision log (§13). With one present, every read
        # and write records allow or refuse before it happens, and a log that
        # cannot be written refuses the operation instead of acting unlogged.
        self._audit = audit
        self._store = client if client is not None else store
        if self._store is None:
            self._store = InMemoryEngramStore()
        # instance-local live index: ns_id -> {slug: (d_tag, content_hash)}
        self._index: dict[str, dict[str, tuple[str, str]]] = {}

    @property
    def store(self) -> object:
        return self._store

    # -- audit ------------------------------------------------------------

    def _audit_entry(
        self,
        *,
        decision: str,
        code: str,
        operation: str,
        ns: Namespace | None = None,
        note: str | None = None,
    ) -> None:
        if self._audit is None:
            return
        entry = {
            "decision": decision,
            "code": code,
            "surface": f"MinipaeMemoryProvider.{operation}",
            "actor": None,
            "sid": ns.agent_id if ns is not None else None,
            "tenant": ns.owner_id if ns is not None else None,
        }
        if note is not None:
            entry["note"] = note
        self._audit.append(entry)

    def _refuse(self, operation: str, ns: Namespace | None, exc: Exception) -> None:
        self._audit_entry(
            decision="refuse",
            code=f"{operation}.refused",
            operation=operation,
            ns=ns,
            note=str(exc),
        )

    def _allow(self, operation: str, ns: Namespace) -> None:
        self._audit_entry(
            decision="allow",
            code=f"{operation}.allowed",
            operation=operation,
            ns=ns,
        )

    # -- internal helpers -------------------------------------------------

    def _check_namespace(self, ns: Namespace) -> tuple[bytes, bytes]:
        """Re-derive keys and refuse forged/mismatched namespace handles."""
        expected = self._boundary.ns_id(ns.owner_id, ns.agent_id)
        if expected != ns.ns_id or ns.slug != namespace_slug(ns.ns_id):
            raise StoreError(
                "namespace handle does not match the authorized boundary "
                f"(ns_id {ns.ns_id!r}, slug {ns.slug!r})"
            )
        ns_key = self._boundary.namespace_key(ns.owner_id, ns.agent_id, ns.ns_id)
        loc_key = self._boundary.locator_key(ns.owner_id, ns.agent_id)
        return ns_key, loc_key

    def _full_slug(self, ns: Namespace, slug: str) -> str:
        if not isinstance(slug, str) or not slug:
            raise StoreError(f"invalid slug: {slug!r}")
        if slug == ns.slug or slug.startswith(ns.slug + "/"):
            full = slug
        elif slug.startswith("mem/"):
            raise StoreError(
                f"cross-namespace slug refused: {slug!r} is outside {ns.slug!r}"
            )
        else:  # relative slug under this namespace
            full = ns.slug + "/" + slug
        try:
            require_slug(full)
        except ValueError as exc:
            raise StoreError(str(exc)) from exc
        if not _valid_slug(full):
            raise StoreError(f"invalid slug: {full!r}")
        return full

    def _store_set(self, slug: str, value: str) -> None:
        try:
            ok = self._store.set(slug, value)  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - fail closed with context
            raise StoreError(f"store set failed for {slug!r}: {exc}") from exc
        if ok is False:
            raise StoreError(f"store refused engram {slug!r}")

    def _store_get(self, slug: str) -> str | None:
        try:
            return self._store.get(slug)  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001
            raise StoreError(f"store get failed for {slug!r}: {exc}") from exc

    # -- MemoryProvider interface ----------------------------------------

    def create_namespace(
        self,
        owner: OwnerRef,
        agent: AgentRef,
        *,
        seed: Mapping[str, str] | None = None,
    ) -> Namespace:
        ns_id = self._boundary.ns_id(owner.owner_id, agent.agent_id)
        ns = Namespace(
            owner_id=owner.owner_id,
            agent_id=agent.agent_id,
            slug=namespace_slug(ns_id),
            ns_id=ns_id,
            sealing_class=SEALING_CLASS,
            fingerprint=self._boundary.fingerprint(owner.owner_id, agent.agent_id),
        )
        # A namespace handle is itself an authorisation decision (§13).
        self._allow("memory.namespace", ns)
        self._index.setdefault(ns_id, {})
        if seed:
            self.put_many(ns, seed)
        return ns

    def put(self, ns: Namespace, slug: str, value: str) -> EngramPointer:
        try:
            ns_key, _ = self._check_namespace(ns)
            full = self._full_slug(ns, slug)
            if not isinstance(value, str):
                raise StoreError("engram value must be str")
        except StoreError as exc:
            self._refuse("memory.write", ns, exc)
            raise
        self._allow("memory.write", ns)
        blob = seal(ns_key, value.encode("utf-8"), full.encode("utf-8"))
        self._store_set(full, blob)
        tag = _d_tag(full, ns_key)
        self._index.setdefault(ns.ns_id, {})[full] = (tag, content_hash(blob.encode("utf-8")))
        return EngramPointer(slug=full, d_tag=tag)

    def put_many(
        self, ns: Namespace, entries: Mapping[str, str]
    ) -> list[EngramPointer]:
        """Bulk-import engrams (Phase 5 runtime bulk import).

        Validation is all-first: every slug/value is checked (namespace
        binding, slug grammar, str values) before anything is written, so
        an invalid entry aborts the batch with the store untouched.
        Writes then proceed sequentially and fail closed with
        :class:`StoreError`; a mid-batch store failure is NOT rolled back
        (already-written engrams stay written and indexed — bulk import
        is resumable by re-running it, entries overwrite idempotently).
        Returns pointers in input order.
        """
        ns_key, _ = self._check_namespace(ns)
        if not isinstance(entries, Mapping):
            raise StoreError("bulk import entries must be a mapping of slug to value")
        planned: list[tuple[str, str]] = []
        for slug, value in entries.items():
            full = self._full_slug(ns, slug)  # raises StoreError pre-write
            if not isinstance(value, str):
                raise StoreError(f"engram value for {slug!r} must be str")
            planned.append((full, value))
        pointers: list[EngramPointer] = []
        for full, value in planned:
            blob = seal(ns_key, value.encode("utf-8"), full.encode("utf-8"))
            self._store_set(full, blob)
            tag = _d_tag(full, ns_key)
            self._index.setdefault(ns.ns_id, {})[full] = (
                tag,
                content_hash(blob.encode("utf-8")),
            )
            pointers.append(EngramPointer(slug=full, d_tag=tag))
        return pointers

    def get(self, ns: Namespace, slug: str) -> str | None:
        try:
            ns_key, _ = self._check_namespace(ns)
            full = self._full_slug(ns, slug)
        except StoreError as exc:
            self._refuse("memory.read", ns, exc)
            raise
        self._allow("memory.read", ns)
        blob = self._store_get(full)
        if blob is None:
            return None
        try:
            return open_seal(ns_key, blob, full.encode("utf-8")).decode("utf-8")
        except (SealError, UnicodeDecodeError) as exc:
            raise StoreError(f"sealed engram at {full!r} failed to open: {exc}") from exc

    def tombstone(self, ns: Namespace, slug: str) -> EngramPointer:
        try:
            ns_key, _ = self._check_namespace(ns)
            full = self._full_slug(ns, slug)
        except StoreError as exc:
            self._refuse("memory.tombstone", ns, exc)
            raise
        self._allow("memory.tombstone", ns)
        tag = _d_tag(full, ns_key)
        deleted = False
        delete = getattr(self._store, "delete", None)
        build_and_publish = getattr(self._store, "_build_and_publish", None)
        try:
            if callable(delete):
                deleted = delete(full) is not False
            elif callable(build_and_publish):
                # NipaeClient tombstone shape: body with value null.
                deleted = build_and_publish(full, {"slug": full, "value": None}) is not False
            elif callable(getattr(self._store, "set", None)):
                self._store.set(full, "")  # last resort: empty == dead for this store
                deleted = True
        except Exception as exc:  # noqa: BLE001
            raise StoreError(f"tombstone failed for {full!r}: {exc}") from exc
        if not deleted:
            raise StoreError(f"store refused tombstone for {full!r}")
        self._index.get(ns.ns_id, {}).pop(full, None)
        return EngramPointer(slug=full, d_tag=tag)

    def memory_root(self, ns: Namespace) -> MemoryRoot:
        self._check_namespace(ns)
        leaves = [
            leaf_hash(tag, chash)
            for tag, chash in self._index.get(ns.ns_id, {}).values()
        ]
        return MemoryRoot(root=merkle_root(leaves))

    def anchor_export(self, ns: Namespace) -> dict:
        """Read-only anchor input: SID namespace_root + recovery manifest.

        Cross-side contract (Bino-routed option A): an anchor signs THIS
        root — the §4.5 Merkle root the SID certificate commits to via
        ``memory.namespace_root`` — never a separately computed plaintext
        root. The manifest is the recovery checklist the adapter already
        holds: ``{full_slug: {"d_tag": ..., "content_hash": ...}}`` for
        every live engram (content_hash is over the sealed stored blob,
        exactly as the put path recorded it). Contains no plaintext and
        no keys. Returns a fresh dict each call — mutating it cannot
        affect the provider. Empty namespace: ``namespace_root`` is the
        §4.5 empty root, ``entries`` is ``{}``, ``count`` is 0.
        """
        self._check_namespace(ns)
        index = self._index.get(ns.ns_id, {})
        entries = {
            slug: {"d_tag": tag, "content_hash": chash}
            for slug, (tag, chash) in sorted(index.items())
        }
        return {
            "namespace_root": self.memory_root(ns).root,
            "ns_id": ns.ns_id,
            "count": len(entries),
            "entries": entries,
        }

    def sealed_locator(self, ns: Namespace) -> SealedLocator:
        _, loc_key = self._check_namespace(ns)
        plaintext = json.dumps(
            {
                "slug": ns.slug,
                "ns_id": ns.ns_id,
                "namespace_root": self.memory_root(ns).root,
                "fingerprint": ns.fingerprint,
                "sealing_class": ns.sealing_class,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        blob = seal(loc_key, plaintext, _LOCATOR_AAD_PREFIX + ns.ns_id.encode("utf-8"))
        return SealedLocator(payload=wrap_locator(blob))

    # -- recovery helper (64-hex re-derivation is boundary-gated) ---------

    def open_locator(self, ns: Namespace, payload: str) -> dict:
        """Open a sealed locator under this namespace's boundary key.

        Recovery/birth-verification path only; the payload itself is safe
        to store in a SID draft precisely because opening needs the key.
        """
        _, loc_key = self._check_namespace(ns)
        try:
            blob = unwrap_locator(payload)
            raw = open_seal(loc_key, blob, _LOCATOR_AAD_PREFIX + ns.ns_id.encode("utf-8"))
            data = json.loads(raw.decode("utf-8"))
        except (SealError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise StoreError(f"sealed locator failed to open: {exc}") from exc
        if not isinstance(data, dict) or data.get("ns_id") != ns.ns_id:
            raise StoreError("sealed locator belongs to a different namespace")
        return data
