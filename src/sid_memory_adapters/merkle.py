"""Deterministic binary Merkle root — spec §4.5 ``namespace_root``.

The root commits to the engram index (d-tag → content hash) without
carrying any content: a commitment, never the memory itself. Leaves are
sorted so the root is order-independent and reproducible at recovery.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

#: Root of an empty index (no seed engrams yet).
EMPTY_ROOT = hashlib.sha256(b"sidmem/empty-root").hexdigest()


def content_hash(plaintext: bytes) -> str:
    return hashlib.sha256(plaintext).hexdigest()


def leaf_hash(d_tag: str, hashed_content: str) -> str:
    """One leaf: address (HMAC d-tag) bound to a one-way content hash."""
    if not _HEX64.match(d_tag) or not _HEX64.match(hashed_content):
        raise ValueError("d_tag and content hash must be 64-hex")
    return hashlib.sha256(f"{d_tag}:{hashed_content}".encode("ascii")).hexdigest()


def merkle_root(leaves: Iterable[str]) -> str:
    """SHA-256 binary Merkle over hex leaves; pairs hashed left||right,
    an odd trailing node is promoted unchanged."""
    level = sorted(
        hashlib.sha256(bytes.fromhex(leaf)).digest() for leaf in leaves
    )
    if not level:
        return EMPTY_ROOT
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()
