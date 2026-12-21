"""Security boundary tests: tenant isolation, scope auth, JWT, and expired policy fail-closed."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from governed_memory.core.exceptions import AuthorizationError, PolicyExpiredError
from governed_memory.core.models import (
    CommitRequest,
    FactInput,
    MemoryDomain,
    ProvenanceInput,
    QueryRequest,
)


async def test_cross_tenant_isolation(gmi_env) -> None:
    alpha_resp = gmi_env.client.post(
        "/v1/memory/commit",
        headers={"X-API-Key": "billing-key"},
        json={
            "scope": "billing",
            "memory_type": "enterprise",
            "fact": {"subject": "ALPHA_CUST", "predicate": "tier", "value": "gold"},
            "provenance": {"source": "billing_service", "source_id": "a1"},
        },
    )
    assert alpha_resp.status_code == 200
    alpha_fact_id = alpha_resp.json()["fact_id"]

    # Beta tenant cannot read Alpha's fact by ID or query
    beta_get = gmi_env.client.get(
        f"/v1/memory/{alpha_fact_id}",
        headers={"X-API-Key": "beta-key"},
    )
    assert beta_get.status_code == 404

    beta_query = gmi_env.client.post(
        "/v1/memory/query",
        headers={"X-API-Key": "beta-key"},
        json={"scopes": ["billing"], "subject": "ALPHA_CUST"},
    )
    assert beta_query.status_code == 200
    assert beta_query.json()["total"] == 0


async def test_unauthorized_scope_write_and_read_denied(gmi_env) -> None:
    # support-reader cannot write to billing
    r_write = gmi_env.client.post(
        "/v1/memory/commit",
        headers={"X-API-Key": "support-key"},
        json={
            "scope": "billing",
            "fact": {"subject": "C1", "predicate": "p", "value": "v"},
            "provenance": {"source": "billing_service", "source_id": "s1"},
        },
    )
    assert r_write.status_code == 403

    # billing-writer cannot read restricted hr scope
    r_read = gmi_env.client.post(
        "/v1/memory/query",
        headers={"X-API-Key": "billing-key"},
        json={"scopes": ["hr"], "query": "salary"},
    )
    assert r_read.status_code == 403


async def test_jwt_authentication_and_forged_tenant_claim_rejected(gmi_env) -> None:
    token = jwt.encode(
        {
            "sub": "billing-writer",
            "tenant_id": str(gmi_env.tenant_id),
            "iss": gmi_env.service.settings.jwt_issuer,
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        gmi_env.service.settings.jwt_secret,
        algorithm=gmi_env.service.settings.jwt_algorithm,
    )
    identity = await gmi_env.service.authenticate(bearer_token=token, trace_id="jwt-ok")
    assert identity.agent_id == "billing-writer"
    assert identity.tenant_id == gmi_env.tenant_id

    forged_token = jwt.encode(
        {
            "sub": "billing-writer",
            "tenant_id": str(gmi_env.other_tenant_id),
            "iss": gmi_env.service.settings.jwt_issuer,
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        gmi_env.service.settings.jwt_secret,
        algorithm=gmi_env.service.settings.jwt_algorithm,
    )
    with pytest.raises(Exception):
        await gmi_env.service.authenticate(bearer_token=forged_token, trace_id="jwt-bad")


async def test_expired_policy_fails_closed(gmi_env) -> None:
    await gmi_env.service.set_policy(
        tenant_id=gmi_env.tenant_id,
        policy_type="rbac",
        rules={"roles": {"writer": ["memory:query"]}},
        ttl_seconds=-10,  # Already expired
    )
    with pytest.raises(PolicyExpiredError):
        await gmi_env.service.authenticate(api_key="billing-key", trace_id="exp-pol")


async def test_revoked_agent_cannot_authenticate(gmi_env) -> None:
    async with gmi_env.service.storage.transaction() as session:
        await session.update_agent_status(gmi_env.tenant_id, "support-reader", "revoked")
    with pytest.raises(AuthorizationError):
        await gmi_env.service.authenticate(api_key="support-key", trace_id="revoked")
