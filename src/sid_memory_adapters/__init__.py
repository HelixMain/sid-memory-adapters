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
from .seal import SealError

# NOTE: MinipaeMemoryProvider/StoreError (.minipae_adapter) and
# SidDraft/DraftError/UnauthorizedUpdate/requires_authorized_update
# (.sid_draft) were imported here in the initial import but those modules
# were not included in the repo, so the package could not be imported at
# all. They are omitted until the modules land; see report to Bino.

__all__ = [
    "AgentRef",
    "EngramPointer",
    "KeyBoundary",
    "MemoryProvider",
    "MemoryRoot",
    "Namespace",
    "OwnerRef",
    "SealError",
    "SealedLocator",
    "generate_root_secret",
]

__version__ = "0.1.0"
