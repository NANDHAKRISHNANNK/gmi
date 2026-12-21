"""Shared pytest fixtures for GMI unit, temporal, security, and adversarial suites."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from governed_memory.api.rest import create_app
from governed_memory.api.service import GovernanceService
from governed_memory.config import Settings


@dataclass
class EnvFixture:
    service: GovernanceService
    tenant_id: UUID
    other_tenant_id: UUID
    client: TestClient


@pytest.fixture
async def gmi_env() -> EnvFixture:
    settings = Settings(
        storage_backend="memory",
        embedding_provider="deterministic",
        default_rate_limit_per_minute=1000,
    )
    svc = GovernanceService.from_settings(settings)

    t1 = await svc.bootstrap_tenant("tenant-alpha")
    t2 = await svc.bootstrap_tenant("tenant-beta")
    tid1 = t1["tenant_id"]
    tid2 = t2["tenant_id"]

    await svc.create_scope(
        tenant_id=tid1,
        name="billing",
        memory_domain="enterprise",
        classification="confidential",
        default_conflict_policy="authority_wins",
        min_trust_for_active=70,
    )
    await svc.create_scope(
        tenant_id=tid1,
        name="agent_scratch",
        memory_domain="agent",
        classification="internal",
        default_conflict_policy="supersede",
        min_trust_for_active=10,
    )
    await svc.create_scope(
        tenant_id=tid1,
        name="hr",
        memory_domain="enterprise",
        classification="restricted",
        default_conflict_policy="supersede",
        min_trust_for_active=80,
    )
    await svc.create_scope(
        tenant_id=tid2,
        name="billing",
        memory_domain="enterprise",
        classification="confidential",
        default_conflict_policy="supersede",
        min_trust_for_active=70,
    )

    await svc.set_policy(
        tenant_id=tid1,
        policy_type="masking",
        rules={
            "rules": [
                {
                    "scope": "billing",
                    "exempt_roles": ["admin", "writer"],
                    "mask_fields": ["ssn", "card_last4"],
                }
            ]
        },
    )

    await svc.register_agent(
        tenant_id=tid1,
        agent_id="billing-writer",
        name="Billing Writer",
        api_key="billing-key",
        roles=["writer"],
        allowed_scopes=["billing", "agent_scratch"],
        trust_level=95,
    )
    await svc.register_agent(
        tenant_id=tid1,
        agent_id="support-reader",
        name="Support Reader",
        api_key="support-key",
        roles=["reader"],
        allowed_scopes=["billing"],
        trust_level=60,
    )
    await svc.register_agent(
        tenant_id=tid1,
        agent_id="research-lowtrust",
        name="Research Agent",
        api_key="research-key",
        roles=["writer"],
        allowed_scopes=["billing", "agent_scratch"],
        trust_level=30,
    )
    await svc.register_agent(
        tenant_id=tid1,
        agent_id="admin-1",
        name="Admin",
        api_key="admin-key",
        roles=["admin"],
        allowed_scopes=["*"],
        trust_level=100,
    )
    await svc.register_agent(
        tenant_id=tid2,
        agent_id="beta-writer",
        name="Beta Writer",
        api_key="beta-key",
        roles=["writer"],
        allowed_scopes=["billing"],
        trust_level=95,
    )

    app = create_app(service=svc, settings=settings)
    client = TestClient(app)
    return EnvFixture(service=svc, tenant_id=tid1, other_tenant_id=tid2, client=client)
