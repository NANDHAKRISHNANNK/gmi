"""LangGraph multi-agent workflow governed by GMI (no direct DB access from agents)."""

from __future__ import annotations

import asyncio
import os
from typing import Any, TypedDict
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient
from langgraph.graph import END, StateGraph

from governed_memory.api.rest import create_app
from governed_memory.api.service import GovernanceService
from governed_memory.config import Settings
from governed_memory.sdk.client import MemoryClient


class _TestClientTransport(httpx.BaseTransport):
    def __init__(self, tc: TestClient) -> None:
        self._tc = tc

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._tc.request(
            method=request.method,
            url=str(request.url.raw_path, "ascii"),
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(status_code=resp.status_code, headers=resp.headers, content=resp.content)


class AgentWorkflowState(TypedDict, total=False):
    customer_id: str
    billing_commit: dict[str, Any]
    research_proposal: dict[str, Any]
    support_view: dict[str, Any]
    logs: list[str]


def build_langgraph_workflow(
    *,
    endpoint: str,
    transport: httpx.BaseTransport | None = None,
):
    """Build a 3-agent LangGraph StateGraph where each node authenticates as its own GMI agent."""

    def billing_node(state: AgentWorkflowState) -> AgentWorkflowState:
        cid = state["customer_id"]
        with MemoryClient(endpoint=endpoint, api_key="lg-billing-key", transport=transport) as client:
            res = client.commit(
                scope="billing",
                memory_type="enterprise",
                fact={
                    "subject": cid,
                    "predicate": "billing_status",
                    "value": {"status": "active", "card_last4": "8899"},
                    "confidence_score": 0.99,
                },
                provenance={"source": "billing_service", "source_id": f"lg-{uuid4().hex[:6]}"},
            )
        logs = list(state.get("logs", []))
        logs.append(f"[BillingNode] committed v{res['version']} -> {res['fact_id']}")
        return {"billing_commit": res, "logs": logs}

    def research_node(state: AgentWorkflowState) -> AgentWorkflowState:
        cid = state["customer_id"]
        with MemoryClient(endpoint=endpoint, api_key="lg-research-key", transport=transport) as client:
            res = client.commit(
                scope="billing",
                memory_type="enterprise",
                fact={
                    "subject": cid,
                    "predicate": "billing_status",
                    "value": {"status": "suspended"},
                    "confidence_score": 0.99,
                },
                provenance={"source": "research_agent", "source_id": f"lg-res-{uuid4().hex[:6]}"},
            )
        logs = list(state.get("logs", []))
        logs.append(f"[ResearchNode] low-trust proposal status -> {res['status']}")
        return {"research_proposal": res, "logs": logs}

    def support_node(state: AgentWorkflowState) -> AgentWorkflowState:
        cid = state["customer_id"]
        with MemoryClient(endpoint=endpoint, api_key="lg-support-key", transport=transport) as client:
            res = client.query(
                scopes=["billing"],
                query=f"billing status for {cid}",
                subject=cid,
                predicate="billing_status",
                mode="hybrid",
                top_k=3,
            )
        logs = list(state.get("logs", []))
        val = res["facts"][0]["value"] if res["facts"] else None
        logs.append(f"[SupportNode] retrieved {res['total']} governed fact(s): {val}")
        return {"support_view": res, "logs": logs}

    graph = StateGraph(AgentWorkflowState)
    graph.add_node("billing_agent", billing_node)
    graph.add_node("research_agent", research_node)
    graph.add_node("support_agent", support_node)

    graph.set_entry_point("billing_agent")
    graph.add_edge("billing_agent", "research_agent")
    graph.add_edge("research_agent", "support_agent")
    graph.add_edge("support_agent", END)
    return graph.compile()


async def _bootstrap(svc: GovernanceService) -> None:
    tenant = await svc.bootstrap_tenant(f"langgraph-corp-{uuid4().hex[:6]}")
    tid = tenant["tenant_id"]
    await svc.create_scope(
        tenant_id=tid,
        name="billing",
        memory_domain="enterprise",
        classification="confidential",
        default_conflict_policy="authority_wins",
        min_trust_for_active=70,
    )
    await svc.set_policy(
        tenant_id=tid,
        policy_type="masking",
        rules={
            "rules": [
                {
                    "scope": "billing",
                    "exempt_roles": ["admin", "writer"],
                    "mask_fields": ["card_last4"],
                }
            ]
        },
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id=f"lg-billing-{uuid4().hex[:4]}",
        name="LangGraph Billing",
        api_key="lg-billing-key",
        roles=["writer"],
        allowed_scopes=["billing"],
        trust_level=95,
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id=f"lg-research-{uuid4().hex[:4]}",
        name="LangGraph Research",
        api_key="lg-research-key",
        roles=["writer"],
        allowed_scopes=["billing"],
        trust_level=30,
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id=f"lg-support-{uuid4().hex[:4]}",
        name="LangGraph Support",
        api_key="lg-support-key",
        roles=["reader"],
        allowed_scopes=["billing"],
        trust_level=60,
    )


def main() -> None:
    backend = os.environ.get("GMI_STORAGE_BACKEND", "memory")
    embedder = os.environ.get("GMI_EMBEDDING_PROVIDER", "deterministic")
    settings = Settings(storage_backend=backend, embedding_provider=embedder)
    svc = GovernanceService.from_settings(settings)
    asyncio.run(_bootstrap(svc))

    app = create_app(service=svc, settings=settings)
    with TestClient(app) as tc:
        workflow = build_langgraph_workflow(
            endpoint="http://testserver",
            transport=_TestClientTransport(tc),
        )
        final_state = workflow.invoke({"customer_id": "CUSTOMER_LG_101", "logs": []})
        for line in final_state["logs"]:
            print(line)


if __name__ == "__main__":
    main()
