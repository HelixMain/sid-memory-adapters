"""Cross-tenant isolation evidence for the memory port (§13).

This repo has no HTTP surface, no token boundary and no registry document, so
there is nothing to attack over a wire: the isolation primitive is the
per-(owner, agent) derived key. These tests prove that primitive holds even if
the sealed bytes themselves leak — a blob sealed for one tenant does not open
under another tenant's key, and two gatekeepers never derive the same key for
the same ids.

Rotation does not apply: no token is held here. Rotating the root secret is a
gatekeeper act that re-derives every namespace key, and the recovery contract
for that lives in the birth/recovery flow, not in this module.
"""

import unittest

from sid_memory_adapters import (
    AgentRef,
    KeyBoundary,
    MinipaeMemoryProvider,
    OwnerRef,
    StoreError,
)
from sid_memory_adapters.keys import generate_root_secret
from sid_memory_adapters.seal import SealError, open_seal, seal


class CrossTenantTests(unittest.TestCase):
    def setUp(self):
        self.boundary_a = KeyBoundary(generate_root_secret())
        self.boundary_b = KeyBoundary(generate_root_secret())
        self.provider_a = MinipaeMemoryProvider(self.boundary_a)

    def test_two_gatekeepers_never_derive_the_same_namespace_key(self):
        ids = ("owner-1", "sid_oracle-7")
        ns_a = self.boundary_a.ns_id(*ids)
        ns_b = self.boundary_b.ns_id(*ids)
        self.assertNotEqual(ns_a, ns_b)
        key_a = self.boundary_a.namespace_key(*ids, ns_a)
        key_b = self.boundary_b.namespace_key(*ids, ns_b)
        self.assertNotEqual(key_a, key_b)

    def test_a_blob_sealed_for_one_tenant_does_not_open_under_another(self):
        ids = ("owner-1", "sid_oracle-7")
        ns_a = self.boundary_a.ns_id(*ids)
        ns_b = self.boundary_b.ns_id(*ids)
        key_a = self.boundary_a.namespace_key(*ids, ns_a)
        key_b = self.boundary_b.namespace_key(*ids, ns_b)
        aad = ns_a.encode()

        blob = seal(key_a, b"tenant-a secret", aad)
        self.assertEqual(open_seal(key_a, blob, aad), b"tenant-a secret")
        with self.assertRaises(SealError):
            open_seal(key_b, blob, aad)
        # Even with the right key, another namespace's context refuses it.
        with self.assertRaises(SealError):
            open_seal(key_a, blob, ns_b.encode())

    def test_another_owner_cannot_read_through_its_own_handle(self):
        owner_a = OwnerRef("owner-1")
        owner_b = OwnerRef("owner-2")
        agent = AgentRef("sid_oracle-7")
        ns_a = self.provider_a.create_namespace(owner_a, agent, seed={"profile/name": "Oracle"})

        # A second tenant of the same provider gets a different namespace with
        # the same slug space and cannot address tenant A's entries through it.
        ns_b = self.provider_a.create_namespace(owner_b, agent, seed={"profile/name": "Other"})
        self.assertNotEqual(ns_a.ns_id, ns_b.ns_id)
        self.assertEqual(self.provider_a.get(ns_b, "profile/name"), "Other")
        # Addressing tenant A by its full slug through tenant B's handle is
        # refused outright, not silently answered from the wrong namespace.
        with self.assertRaises(StoreError):
            self.provider_a.get(ns_b, ns_a.slug + "/profile/name")


if __name__ == "__main__":
    unittest.main()
