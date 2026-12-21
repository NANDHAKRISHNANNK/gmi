"""Core functional, conflict policy, masking, SDK, and MCP parity tests."""

from __future__ import annotations

import json

import httpx

from governed_memory.api.mcp import create_mcp_server
from governed_memory.core.models import (
    CommitRequest,
    ConflictStrategy,
    FactInput,
    MemoryDomain,
    ProvenanceInput,
    QueryRequest,
    RetrievalOptions,
)
from governed_memory.sdk.client import MemoryClient


class _TestClientTransport(httpx.BaseTransport):
    """Adapts Starlette/FastAPI TestClient to synchronous httpx.BaseTransport for SDK tests."""

    def __init__(self, test_client) -> None:
        self._tc = test_client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._tc.request(
            method=request.method,
            url=str(request.url.raw_path, "ascii"),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(
            status_code=resp.status_code, headers=resp.headers, content=resp.content
        )


async def test_commit_read_history_and_masking_via_sdk(gmi_env) -> None:
    transport = _TestClientTransport(gmi_env.client)
    with MemoryClient(
        endpoint="http://testserver", api_key="billing-key", transport=transport
    ) as billing_sdk:
        res1 = billing_sdk.commit(
            scope="billing",
            fact={
                "subject": "CUSTOMER_101",
                "predicate": "billing_status",
                "value": {"status": "active", "card_last4": "4242"},
            },
            provenance={"source": "billing_service", "source_id": "evt_1"},
            idempotency_key="idem-1",
        )
        assert res1["status"] == "committed"
        assert res1["version"] == 1

        # Update creates version 2 without erasing version 1
        res2 = billing_sdk.commit(
            scope="billing",
            fact={
                "subject": "CUSTOMER_101",
                "predicate": "billing_status",
                "value": {"status": "past_due", "card_last4": "4242"},
            },
            provenance={"source": "billing_service", "source_id": "evt_2"},
            idempotency_key="idem-2",
        )
        assert res2["version"] == 2
        assert res1["fact_id"] in res2["superseded_fact_ids"]

        hist = billing_sdk.history(res2["fact_id"])
        assert len(hist["versions"]) == 2
        assert hist["versions"][0]["status"] == "superseded"
        assert hist["versions"][1]["status"] == "active"

    # Support reader sees masked card_last4
    with MemoryClient(
        endpoint="http://testserver", api_key="support-key", transport=transport
    ) as support_sdk:
        q = support_sdk.query(
            scopes=["billing"], subject="CUSTOMER_101", predicate="billing_status"
        )
        assert q["total"] == 1
        assert q["facts"][0]["value"]["status"] == "past_due"
        assert q["facts"][0]["value"]["card_last4"] == "***REDACTED***"


async def test_mcp_and_rest_share_identical_governance(gmi_env) -> None:
    mcp = create_mcp_server(gmi_env.service)
    tools = {t.name: t for t in await mcp.list_tools()}
    assert {
        "memory_commit",
        "memory_query",
        "memory_get",
        "memory_history",
        "memory_quarantine_preview",
        "memory_approve",
        "memory_quarantine",
        "memory_audit",
    }.issubset(tools.keys())

    # Commit via MCP as billing-writer
    call_res = await mcp.call_tool(
        "memory_commit",
        {
            "scope": "billing",
            "subject": "CUSTOMER_202",
            "predicate": "plan",
            "value": {"tier": "enterprise"},
            "source": "billing_service",
            "source_id": "evt_mcp_1",
            "api_key": "billing-key",
        },
    )
    commit_out = (
        call_res.structuredContent
        if getattr(call_res, "structuredContent", None)
        else json.loads(call_res.content[0].text)
    )
    assert commit_out["status"] == "committed"

    await gmi_env.service.outbox_worker.process_once()

    # Query via REST as support-reader
    resp = gmi_env.client.post(
        "/v1/memory/query",
        headers={"X-API-Key": "support-key"},
        json={
            "scopes": ["billing"],
            "query": "CUSTOMER_202 enterprise plan",
            "retrieval": {"mode": "hybrid", "top_k": 5},
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["facts"][0]["value"]["tier"] == "enterprise"


async def test_conflict_coexist_strategy(gmi_env) -> None:
    identity = await gmi_env.service.authenticate(api_key="billing-key", trace_id="t-coexist")
    r1 = await gmi_env.service.commit(
        CommitRequest(
            scope="agent_scratch",
            memory_type=MemoryDomain.AGENT,
            fact=FactInput(subject="USER_1", predicate="note", value="prefers email"),
            provenance=ProvenanceInput(source="internal_agent", source_id="n1"),
            conflict_policy_override=ConflictStrategy.COEXIST,
        ),
        identity,
    )
    r2 = await gmi_env.service.commit(
        CommitRequest(
            scope="agent_scratch",
            memory_type=MemoryDomain.AGENT,
            fact=FactInput(subject="USER_1", predicate="note", value="timezone IST"),
            provenance=ProvenanceInput(source="internal_agent", source_id="n2"),
            conflict_policy_override=ConflictStrategy.COEXIST,
        ),
        identity,
    )
    assert r1.fact_id != r2.fact_id
    res = await gmi_env.service.query(
        QueryRequest(
            scopes=["agent_scratch"], subject="USER_1", retrieval=RetrievalOptions(mode="keyword")
        ),
        identity,
    )
    assert res.total == 2
