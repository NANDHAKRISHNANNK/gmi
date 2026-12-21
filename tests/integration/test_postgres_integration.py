"""PostgreSQL + pgvector integration tests (executed when GMI_TEST_DATABASE_URL is set)."""

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from sqlalchemy import text

from governed_memory.api.service import GovernanceService
from governed_memory.config import Settings
from governed_memory.core.models import (
    CommitRequest,
    FactInput,
    MemoryDomain,
    ProvenanceInput,
    QueryRequest,
    RetrievalOptions,
)
from governed_memory.storage.postgres import PostgresStorageBackend

PG_URL = os.environ.get("GMI_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="GMI_TEST_DATABASE_URL not configured")


async def test_postgres_pgvector_end_to_end_and_audit_trigger() -> None:
    assert PG_URL is not None
    settings = Settings(storage_backend="postgres", database_url=PG_URL)
    svc = GovernanceService.from_settings(settings)
    try:
        tenant = await svc.bootstrap_tenant(f"pg-tenant-{uuid4().hex[:8]}")
        tid = tenant["tenant_id"]
        await svc.create_scope(tenant_id=tid, name="billing", memory_domain="enterprise")
        await svc.register_agent(
            tenant_id=tid,
            agent_id=f"pg-agent-{uuid4().hex[:8]}",
            name="PG Agent",
            api_key="pg-secret-key",
            roles=["admin"],
            allowed_scopes=["*"],
            trust_level=95,
        )
        identity = await svc.authenticate(api_key="pg-secret-key", trace_id="pg-1")
        res = await svc.commit(
            CommitRequest(
                scope="billing",
                memory_type=MemoryDomain.ENTERPRISE,
                fact=FactInput(subject="PG_CUST", predicate="status", value="active"),
                provenance=ProvenanceInput(source="billing_service", source_id="pg-evt-1"),
            ),
            identity,
        )
        assert res.status == "committed"
        processed = await svc.outbox_worker.process_once()
        assert processed >= 1

        q = await svc.query(
            QueryRequest(
                scopes=["billing"],
                query="PG_CUST status active",
                retrieval=RetrievalOptions(mode="hybrid", top_k=5),
            ),
            identity,
        )
        assert q.total == 1

        ok, _ = await svc.audit_engine.verify_chain(tid)
        assert ok

        # Verify PostgreSQL append-only trigger blocks UPDATE on audit_receipts
        assert isinstance(svc.storage, PostgresStorageBackend)
        with pytest.raises(Exception):
            async with svc.storage.transaction() as session:
                await session._s.execute(
                    text("UPDATE audit_receipts SET decision = 'tampered' WHERE tenant_id = :tid"),
                    {"tid": tid},
                )
    finally:
        await svc.storage.close()
