"""Memory-provider interface (handoff §26, charter §6).

The interface carries references, pointers and hash commitments only.
Nothing here can hold memory contents destined for a SID document: the
birth flow records a *sealed locator* and an *initial memory root*, never
the memory itself (spec §4.5 — "a reference, a root and a glyph; never the
memory itself").
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Mapping

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class OwnerRef:
    """Creator/principal identity the namespace is owned by."""

    owner_id: str


@dataclass(frozen=True)
class AgentRef:
    """Agent identity — its SID id (e.g. ``sid_oracle-7``)."""

    agent_id: str


@dataclass(frozen=True)
class Namespace:
    """Handle for one isolated namespace (one owner × one agent).

    All fields except ``fingerprint`` are public; the fingerprint is a
    one-way public identity of the derived key pair (§26 key identity),
    never the key itself.
    """

    owner_id: str
    agent_id: str
    slug: str  # "mem/sid/<ns_id>"
    ns_id: str  # 16-hex, deterministic per (owner, agent)
    sealing_class: str  # e.g. "aesgcm-v1"
    fingerprint: str  # 16-hex public key-identity fingerprint


@dataclass(frozen=True)
class EngramPointer:
    """Addressing reference for one engram — HMAC-derived, no contents."""

    slug: str
    d_tag: str  # 64-hex HMAC d-tag (minipae model)

    def __post_init__(self) -> None:
        if not _HEX64.match(self.d_tag):
            raise ValueError("d_tag must be 64-hex")


@dataclass(frozen=True)
class MemoryRoot:
    """Merkle root commitment over an engram index (spec §4.5)."""

    root: str

    def __post_init__(self) -> None:
        if not _HEX64.match(self.root):
            raise ValueError("memory root must be 64-hex")


@dataclass(frozen=True)
class SealedLocator:
    """Locator sealed under the boundary key — opaque to any SID holder."""

    payload: str  # "sidmem/v1:<b64url(nonce)>.<b64url(ciphertext)>"

    def __post_init__(self) -> None:
        if not self.payload.startswith("sidmem/v1:"):
            raise ValueError("locator must use the sidmem/v1 sealing format")


class MemoryProvider(ABC):
    """Authority for agent memory (§26: SID keeps identity, memory keeps contents)."""

    @abstractmethod
    def create_namespace(
        self,
        owner: OwnerRef,
        agent: AgentRef,
        *,
        seed: Mapping[str, str] | None = None,
    ) -> Namespace:
        """Birth-flow steps 1–3: derive keys, create the namespace, seed it.

        ``seed`` keys must live under the namespace slug; the seed becomes
        part of the initial memory root (step 4).
        """

    @abstractmethod
    def put(self, ns: Namespace, slug: str, value: str) -> EngramPointer:
        """Routine memory write — never requires a new SID version (§26)."""

    @abstractmethod
    def get(self, ns: Namespace, slug: str) -> str | None:
        """Read one engram; ``None`` when absent or tombstoned."""

    @abstractmethod
    def tombstone(self, ns: Namespace, slug: str) -> EngramPointer:
        """Mark an engram dead without publishing its contents."""

    @abstractmethod
    def memory_root(self, ns: Namespace) -> MemoryRoot:
        """Current Merkle root over live engrams."""

    @abstractmethod
    def sealed_locator(self, ns: Namespace) -> SealedLocator:
        """Step 5: the reference to store in the SID draft, sealed."""
