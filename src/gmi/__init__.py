"""Governed Memory Infrastructure (GMI) public package exports."""

from gmi.api.service import GovernanceService
from gmi.sdk.client import MemoryClient

__version__ = "1.0.0"
__all__ = ["GovernanceService", "MemoryClient", "__version__"]
