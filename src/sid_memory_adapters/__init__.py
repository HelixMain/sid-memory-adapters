"""sid-memory-adapters — memory-provider interface and minipae-model adapter.

SID is authoritative for identity and permissions; the memory provider is
authoritative for memory (handoff §26). Memory contents never enter a SID
document — only a sealed locator and a Merkle root commitment do.
"""

from .interface import (
    AgentRef,
    EngramPointer,
    MemoryProvider,
    MemoryRoot,
    Namespace,
    OwnerRef,
    SealedLocator,
)
from .keys import KeyBoundary, generate_root_secret
from .minipae_adapter import MinipaeMemoryProvider, StoreError
from .seal import SealError
from .sid_draft import (
    DraftError,
    SidDraft,
    UnauthorizedUpdate,
    requires_authorized_update,
)

__all__ = [
    "AgentRef",
    "DraftError",
    "EngramPointer",
    "KeyBoundary",
    "MemoryProvider",
    "MemoryRoot",
    "MinipaeMemoryProvider",
    "Namespace",
    "OwnerRef",
    "SealError",
    "SealedLocator",
    "SidDraft",
    "StoreError",
    "UnauthorizedUpdate",
    "generate_root_secret",
    "requires_authorized_update",
]

__version__ = "0.1.0"
