"""Immutable verified identity context constructed only by the Authentication Engine."""

from dataclasses import dataclass, field
from uuid import UUID


@dataclass(frozen=True, slots=True)
class VerifiedIdentity:
    """Authenticated caller identity; never constructed from unverified request body fields."""

    tenant_id: UUID
    agent_id: str
    name: str
    fleet_id: UUID | None = None
    roles: tuple[str, ...] = field(default_factory=tuple)
    attributes: dict[str, str] = field(default_factory=dict)
    trust_level: int = 0
    allowed_scopes: tuple[str, ...] = field(default_factory=tuple)
    auth_method: str = "api_key"
    trace_id: str = ""
    request_id: str = ""
