"""MinipaeMemoryProvider + SidDraft tests (offline in-memory store)."""
import unittest

from sid_memory_adapters import (
    AgentRef,
    DraftError,
    KeyBoundary,
    MinipaeMemoryProvider,
    OwnerRef,
    SidDraft,
    StoreError,
    UnauthorizedUpdate,
    generate_root_secret,
)


def make_provider():
    boundary = KeyBoundary(generate_root_secret())
    return boundary, MinipaeMemoryProvider(boundary)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.boundary, self.provider = make_provider()
        self.owner = OwnerRef("owner-1")
        self.agent = AgentRef("sid_oracle-7")

    def test_create_namespace_and_seed_round_trip(self):
        ns = self.provider.create_namespace(
            self.owner, self.agent, seed={"profile/name": "Oracle"}
        )
        self.assertTrue(ns.slug.startswith("mem/sid/"))
        self.assertEqual(ns.ns_id, self.boundary.ns_id("owner-1", "sid_oracle-7"))
        self.assertEqual(self.provider.get(ns, "profile/name"), "Oracle")
        # full-slug addressing works too
        self.assertEqual(self.provider.get(ns, ns.slug + "/profile/name"), "Oracle")

    def test_put_get_tombstone_and_root_changes(self):
        ns = self.provider.create_namespace(self.owner, self.agent)
        empty_root = self.provider.memory_root(ns).root
        ptr = self.provider.put(ns, "notes/today", "draft the charter")
        self.assertEqual(ptr.slug, ns.slug + "/notes/today")
        self.assertEqual(len(ptr.d_tag), 64)
        self.assertEqual(self.provider.get(ns, "notes/today"), "draft the charter")
        self.assertNotEqual(self.provider.memory_root(ns).root, empty_root)
        self.provider.tombstone(ns, "notes/today")
        self.assertIsNone(self.provider.get(ns, "notes/today"))
        self.assertEqual(self.provider.memory_root(ns).root, empty_root)

    def test_cross_namespace_and_invalid_slug_refused(self):
        ns = self.provider.create_namespace(self.owner, self.agent)
        with self.assertRaises(StoreError):
            self.provider.put(ns, "mem/genteam/whatever", "x")
        with self.assertRaises(StoreError):
            self.provider.put(ns, "Bad Slug!", "x")

    def test_stored_value_is_sealed_not_plaintext(self):
        ns = self.provider.create_namespace(self.owner, self.agent)
        self.provider.put(ns, "secret/note", "plaintext-value")
        raw = self.provider.store.get(ns.slug + "/secret/note")
        self.assertIsNotNone(raw)
        self.assertNotIn("plaintext-value", raw)

    def test_sealed_locator_shape_and_recovery(self):
        ns = self.provider.create_namespace(
            self.owner, self.agent, seed={"profile/name": "Oracle"}
        )
        loc = self.provider.sealed_locator(ns)
        self.assertTrue(loc.payload.startswith("sidmem/v1:"))
        opened = self.provider.open_locator(ns, loc.payload)
        self.assertEqual(opened["slug"], ns.slug)
        self.assertEqual(opened["namespace_root"], self.provider.memory_root(ns).root)


class BulkImportTests(unittest.TestCase):
    def setUp(self):
        self.boundary, self.provider = make_provider()
        self.ns = self.provider.create_namespace(OwnerRef("owner-1"), AgentRef("sid_oracle-7"))

    def test_put_many_round_trip_and_root(self):
        empty = self.provider.memory_root(self.ns).root
        pointers = self.provider.put_many(
            self.ns, {"bulk/one": "1", "bulk/two": "2", "bulk/three": "3"}
        )
        self.assertEqual([p.slug for p in pointers], [
            self.ns.slug + "/bulk/one",
            self.ns.slug + "/bulk/two",
            self.ns.slug + "/bulk/three",
        ])
        self.assertEqual(self.provider.get(self.ns, "bulk/two"), "2")
        self.assertNotEqual(self.provider.memory_root(self.ns).root, empty)

    def test_invalid_entry_aborts_before_any_write(self):
        with self.assertRaises(StoreError):
            self.provider.put_many(self.ns, {"bulk/ok": "x", "Bad Slug!": "y"})
        self.assertIsNone(self.provider.get(self.ns, "bulk/ok"))
        self.assertEqual(self.provider.store.list(self.ns.slug), {})

    def test_cross_namespace_entry_aborts_before_any_write(self):
        with self.assertRaises(StoreError):
            self.provider.put_many(
                self.ns, {"bulk/ok": "x", "mem/genteam/evil": "y"}
            )
        self.assertEqual(self.provider.store.list(self.ns.slug), {})

    def test_seed_uses_bulk_path_and_reimport_is_idempotent(self):
        ns2 = self.provider.create_namespace(
            OwnerRef("owner-2"), AgentRef("sid_beta-1"), seed={"a/b": "seeded"}
        )
        self.assertEqual(self.provider.get(ns2, "a/b"), "seeded")
        self.provider.put_many(ns2, {"a/b": "seeded", "a/c": "added"})
        self.assertEqual(self.provider.get(ns2, "a/b"), "seeded")
        self.assertEqual(self.provider.get(ns2, "a/c"), "added")


class AnchorExportTests(unittest.TestCase):
    def setUp(self):
        self.boundary, self.provider = make_provider()
        self.ns = self.provider.create_namespace(OwnerRef("owner-1"), AgentRef("sid_oracle-7"))

    def test_export_root_equals_memory_root_on_seeded_namespace(self):
        self.provider.put_many(self.ns, {"anchor/one": "1", "anchor/two": "2"})
        export = self.provider.anchor_export(self.ns)
        self.assertEqual(export["namespace_root"], self.provider.memory_root(self.ns).root)
        self.assertEqual(export["ns_id"], self.ns.ns_id)
        self.assertEqual(export["count"], 2)

    def test_manifest_entries_match_put_path(self):
        pointer = self.provider.put(self.ns, "anchor/check", "value")
        export = self.provider.anchor_export(self.ns)
        full = self.ns.slug + "/anchor/check"
        self.assertEqual(list(export["entries"]), [full])
        entry = export["entries"][full]
        self.assertEqual(entry["d_tag"], pointer.d_tag)
        # content_hash is over the sealed stored blob, as recorded at put.
        from sid_memory_adapters.merkle import content_hash
        stored = self.provider.store.get(full)
        self.assertEqual(entry["content_hash"], content_hash(stored.encode("utf-8")))

    def test_empty_namespace_export_is_defined(self):
        from sid_memory_adapters.merkle import EMPTY_ROOT
        export = self.provider.anchor_export(self.ns)
        self.assertEqual(export["namespace_root"], EMPTY_ROOT)
        self.assertEqual(export["entries"], {})
        self.assertEqual(export["count"], 0)

    def test_export_is_read_only_copy_and_reflects_tombstone(self):
        self.provider.put(self.ns, "anchor/gone", "x")
        export = self.provider.anchor_export(self.ns)
        export["entries"].clear()
        export["namespace_root"] = "f" * 64
        again = self.provider.anchor_export(self.ns)
        self.assertEqual(again["count"], 1)
        self.assertEqual(again["namespace_root"], self.provider.memory_root(self.ns).root)
        self.provider.tombstone(self.ns, "anchor/gone")
        after = self.provider.anchor_export(self.ns)
        self.assertEqual(after["count"], 0)
        self.assertEqual(after["entries"], {})

    def test_cross_namespace_export_refused(self):
        other = self.provider.create_namespace(OwnerRef("owner-2"), AgentRef("sid_beta-1"))
        with self.assertRaises(StoreError):
            self.provider.anchor_export(other.__class__(
                owner_id="owner-1", agent_id="sid_oracle-7", slug=other.slug,
                ns_id=other.ns_id, sealing_class=other.sealing_class,
                fingerprint=other.fingerprint))


class DraftTests(unittest.TestCase):
    def setUp(self):
        self.boundary, self.provider = make_provider()
        self.owner = OwnerRef("owner-1")
        self.agent = AgentRef("sid_oracle-7")

    def test_birth_produces_memory_block(self):
        draft = SidDraft.birth(
            self.provider, self.owner, self.agent, seed={"profile/name": "Oracle"}
        )
        block = draft.memory_block()
        self.assertTrue(block["locator"].startswith("sidmem/v1:"))
        self.assertEqual(len(block["namespace_root"]), 64)
        self.assertEqual(block["namespace_root"], draft.namespace_root)
        self.assertIsNone(block["glyph_root"])

    def test_post_birth_update_requires_authorization(self):
        draft = SidDraft.birth(self.provider, self.owner, self.agent)
        with self.assertRaises(UnauthorizedUpdate):
            draft.refresh_from_provider(self.provider)
        with self.assertRaises(UnauthorizedUpdate):
            draft.set_namespace_root("0" * 64)
        self.provider.put(draft.namespace, "late/note", "after birth")
        with draft.authorized_update():
            draft.refresh_from_provider(self.provider)
        self.assertEqual(
            draft.namespace_root, self.provider.memory_root(draft.namespace).root
        )

    def test_bad_root_rejected(self):
        draft = SidDraft.birth(self.provider, self.owner, self.agent)
        with draft.authorized_update():
            with self.assertRaises(DraftError):
                draft.set_namespace_root("not-hex")


if __name__ == "__main__":
    unittest.main()
