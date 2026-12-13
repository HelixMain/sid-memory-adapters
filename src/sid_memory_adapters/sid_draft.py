"""SID draft — birth-flow step 5 integration (handoff §26).

The draft is the not-yet-issued SID document's memory block. It carries
only the two commitments spec §4.5 allows — a *sealed locator* and the
*namespace root* — never memory contents and never a raw locator. The
sealed locator is opaque to any SID holder: opening it needs the
gatekeeper's boundary key (see MinipaeMemoryProvider.open_locator).

After birth, changing the memory block is an authorized change. Mutators
guarded by :func:`requires_authorized_update` raise
:class:`UnauthorizedUpdate` unless they run inside
:meth:`SidDraft.authorized_update`.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
from typing import Iterator

from .interface import (
    AgentRef,
    MemoryProvider,
    Namespace,
    OwnerRef,
    SealedLocator,
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class DraftError(RuntimeError):
    """A SID draft is malformed or inconsistent."""


class UnauthorizedUpdate(DraftError):
    """A post-birth memory-block change was attempted without authorization."""


def requires_authorized_update(fn):
    """Guard a SidDraft mutator: it must run inside ``authorized_update()``.

    Works on methods (first argument is the draft) and on plain functions
    taking a draft first. Raises :class:`UnauthorizedUpdate` otherwise —
    fail closed, the way the lifecycle treats unauthorized changes.
    """

    @wraps(fn)
    def wrapper(*args, **kwargs):
        draft = args[0] if args else None
        if not isinstance(draft, SidDraft) or not draft._update_authorized:
            raise UnauthorizedUpdate(
                f"{fn.__qualname__} changes the SID memory block after birth "
                "and requires draft.authorized_update()"
            )
        return fn(*args, **kwargs)

    return wrapper


@dataclass
class SidDraft:
    """The memory block of a SID under construction (spec §4.5)."""

    namespace: Namespace
    namespace_root: str | None = None
    sealed_locator: SealedLocator | None = None
    glyph_root: str | None = None
    birth_glyph: str | None = None
    _update_authorized: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.namespace_root is not None and not _HEX64.match(self.namespace_root):
            raise DraftError(
                f"namespace_root must be 64-hex or null, got {self.namespace_root!r}"
            )

    # -- birth (steps 1-5) -------------------------------------------------

    @classmethod
    def birth(
        cls,
        provider: MemoryProvider,
        owner: OwnerRef,
        agent: AgentRef,
        *,
        seed: Mapping[str, str] | None = None,
        glyph_root: str | None = None,
        birth_glyph: str | None = None,
    ) -> "SidDraft":
        """Run birth-flow steps 1-5 and return the draft memory block.

        Creates the namespace (steps 1-3), seeds it, takes the initial
        memory root (step 4) and seals the locator (step 5). The root is
        read before sealing so the sealed payload commits to it.
        """
        ns = provider.create_namespace(owner, agent, seed=seed)
        root = provider.memory_root(ns).root
        locator = provider.sealed_locator(ns)
        return cls(
            namespace=ns,
            namespace_root=root,
            sealed_locator=locator,
            glyph_root=glyph_root,
            birth_glyph=birth_glyph,
        )

    # -- rendering ---------------------------------------------------------

    def memory_block(self) -> dict:
        """The §4.5 memory block, ready to embed in a SID document.

        ``locator`` is the sealed ``sidmem/v1:...`` payload (or None when
        no locator has been recorded); it is never memory itself.
        """
        return {
            "locator": self.sealed_locator.payload if self.sealed_locator else None,
            "namespace_root": self.namespace_root,
            "glyph_root": self.glyph_root,
            "birth_glyph": self.birth_glyph,
        }

    # -- authorized post-birth updates -------------------------------------

    @contextmanager
    def authorized_update(self) -> Iterator["SidDraft"]:
        """Mark subsequent mutator calls in this block as authorized.

        This is the in-process half of authorization; the caller (the
        gatekeeper/birth flow) is responsible for having checked the
        update is legitimate before entering the block.
        """
        previous = self._update_authorized
        self._update_authorized = True
        try:
            yield self
        finally:
            self._update_authorized = previous

    @requires_authorized_update
    def refresh_from_provider(self, provider: MemoryProvider) -> None:
        """Re-take root + sealed locator from the provider (authorized)."""
        self.namespace_root = provider.memory_root(self.namespace).root
        self.sealed_locator = provider.sealed_locator(self.namespace)

    @requires_authorized_update
    def record_sealed_locator(self, locator: SealedLocator) -> None:
        if not isinstance(locator, SealedLocator):
            raise DraftError(f"expected SealedLocator, got {type(locator).__name__}")
        self.sealed_locator = locator

    @requires_authorized_update
    def set_namespace_root(self, root: str | None) -> None:
        if root is not None and not _HEX64.match(root):
            raise DraftError(f"namespace_root must be 64-hex or null, got {root!r}")
        self.namespace_root = root
