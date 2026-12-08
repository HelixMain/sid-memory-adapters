"""Authorized key boundary — handoff §26 birth-flow step 1 and §40.

Raw key material exists only inside :class:`KeyBoundary`. The boundary
derives per-agent/per-owner keys with HMAC-SHA256; the memory side receives
derived sealing keys, the outside world receives one-way fingerprints.
Nothing here is serializable: the root secret is supplied by the gatekeeper
for a session and never enters a SID document, a store file or a log.
"""
from __future__ import annotations

import hashlib
import hmac
import os

_KDF = b"sidmem-kdf/v1"


def generate_root_secret() -> bytes:
    """32 fresh random bytes for the authorized boundary (gatekeeper-held).

    Tests and birth flows generate this at runtime; it is never written to
    disk by this package.
    """
    return os.urandom(32)


class KeyBoundary:
    """HMAC-SHA256 derivation for one owner's agent namespaces (§26 step 1).

    The same root secret re-derives the same keys, which is what makes
    recovery possible without ever storing a key (§26 recovery tests).
    """

    def __init__(self, root_secret: bytes) -> None:
        if not isinstance(root_secret, (bytes, bytearray)) or len(root_secret) < 32:
            raise ValueError("root_secret must be at least 32 bytes")
        self._root = bytes(root_secret)

    def __repr__(self) -> str:  # never leak material (§40)
        return "KeyBoundary(<redacted>)"

    def _derive(self, *label: str) -> bytes:
        msg = _KDF + b"|" + b"|".join(x.encode("utf-8") for x in label)
        return hmac.new(self._root, msg, hashlib.sha256).digest()

    def ns_id(self, owner_id: str, agent_id: str) -> str:
        """Deterministic public namespace id — exactly one namespace per
        (owner, agent) pair, which is the isolation primitive (§26 step 2)."""
        return self._derive("ns", owner_id, agent_id)[:8].hex()

    def namespace_key(self, owner_id: str, agent_id: str, ns_id: str) -> bytes:
        """32-byte sealing + d-tag key for one namespace (memory side only)."""
        return self._derive("nskey", owner_id, agent_id, ns_id)

    def locator_key(self, owner_id: str, agent_id: str) -> bytes:
        """Key that seals the locator recorded in the SID draft (§26 step 5)."""
        return self._derive("locator", owner_id, agent_id)

    def fingerprint(self, owner_id: str, agent_id: str) -> str:
        """Public key-identity fingerprint (§26 authorized-change class:
        key identity). One-way; revealing it reveals no key material."""
        return self._derive("fp", owner_id, agent_id)[:8].hex()
