"""Governed Memory Infrastructure (GMI) public package exports."""

from governed_memory.api.service import GovernanceService
from governed_memory.sdk.client import MemoryClient

__version__ = "0.1.0"
__all__ = ["GovernanceService", "MemoryClient", "__version__"]
