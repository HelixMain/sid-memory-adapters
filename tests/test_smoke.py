"""Smoke tests: package must import and the seal/merkle round trips must hold.

Regression guard for the initial import, where __init__ imported two
modules (minipae_adapter, sid_draft) that were not in the repo, making
the whole package unimportable.
"""
import unittest

import sid_memory_adapters as pkg
from sid_memory_adapters.keys import KeyBoundary, generate_root_secret
from sid_memory_adapters.merkle import EMPTY_ROOT, merkle_root
from sid_memory_adapters.seal import SealError, open_seal, seal, unwrap_locator, wrap_locator
from sid_memory_adapters.slug import namespace_slug, validate_slug


class SmokeTests(unittest.TestCase):
    def test_package_imports_and_exports(self):
        self.assertEqual(pkg.__version__, "0.1.0")
        for name in pkg.__all__:
            self.assertTrue(hasattr(pkg, name), name)

    def test_seal_round_trip_and_wrong_aad_rejected(self):
        kb = KeyBoundary(generate_root_secret())
        ns = kb.ns_id("owner", "agent")
        key = kb.namespace_key("owner", "agent", ns)
        blob = seal(key, b"engram", b"aad-1")
        self.assertEqual(open_seal(key, blob, b"aad-1"), b"engram")
        with self.assertRaises(SealError):
            open_seal(key, blob, b"wrong-aad")
        self.assertEqual(unwrap_locator(wrap_locator(blob)), blob)

    def test_namespace_isolation_and_slug(self):
        kb = KeyBoundary(generate_root_secret())
        self.assertNotEqual(kb.ns_id("o", "a"), kb.ns_id("o", "b"))
        self.assertTrue(validate_slug(namespace_slug(kb.ns_id("o", "a"))))

    def test_merkle_empty_root(self):
        self.assertEqual(merkle_root([]), EMPTY_ROOT)


if __name__ == "__main__":
    unittest.main()
