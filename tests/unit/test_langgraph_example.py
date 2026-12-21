"""Verify LangGraph multi-agent workflow integrates cleanly with GMI."""

from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

from examples.langgraph_billing.langgraph_agent import (
    _bootstrap,
    _TestClientTransport,
    build_langgraph_workflow,
)
from governed_memory.api.rest import create_app
from governed_memory.api.service import GovernanceService
from governed_memory.config import Settings


def test_langgraph_workflow_governed_memory() -> None:
    settings = Settings(
        storage_backend="memory",
        embedding_provider="deterministic",
        default_rate_limit_per_minute=1000,
    )
    svc = GovernanceService.from_settings(settings)
    asyncio.run(_bootstrap(svc))

    app = create_app(service=svc, settings=settings)
    with TestClient(app) as tc:
        workflow = build_langgraph_workflow(
            endpoint="http://testserver",
            transport=_TestClientTransport(tc),
        )
        final_state = workflow.invoke({"customer_id": "CUSTOMER_LG_99", "logs": []})

    assert final_state["billing_commit"]["status"] == "committed"
    assert final_state["research_proposal"]["status"] == "pending_review"
    assert final_state["support_view"]["total"] == 1
    assert final_state["support_view"]["facts"][0]["value"]["status"] == "active"
    assert final_state["support_view"]["facts"][0]["value"]["card_last4"] == "***REDACTED***"
