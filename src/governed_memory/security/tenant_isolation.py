"""Tenant isolation guard ensuring every resource access stays within verified tenant."""

from uuid import UUID

from governed_memory.core.exceptions import TenantIsolationError
from governed_memory.core.identity import VerifiedIdentity


def assert_same_tenant(
    identity: VerifiedIdentity, resource_tenant_id: UUID, resource_name: str = "resource"
) -> None:
    """Fail closed if a resource belongs to a different tenant than the verified identity."""
    if identity.tenant_id != resource_tenant_id:
        raise TenantIsolationError(
            f"Cross-tenant access denied for {resource_name}",
            details={"actor_tenant": str(identity.tenant_id)},
        )
