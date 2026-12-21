"""MCP Server exposing all 8 GMI tools through the shared GovernanceService."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from mcp.server.mcpserver import MCPServer

from governed_memory.api.gateway import UniversalGateway
from governed_memory.api.service import GovernanceService
from governed_memory.core.models import (
    ApprovalRequest,
    AuditQueryRequest,
    CommitRequest,
    FactInput,
    MemoryDomain,
    ProvenanceInput,
    QuarantineExecuteRequest,
    QuarantinePreviewRequest,
    QuarantineTarget,
    QuarantineTargetType,
    QueryRequest,
    RetrievalOptions,
    TemporalFilter,
)


def create_mcp_server(
    service: GovernanceService, *, default_api_key: str | None = None
) -> MCPServer:
    """Create an MCP server whose tools call the exact same GovernanceService as REST."""
    mcp = MCPServer("governed-memory")
    gateway = UniversalGateway(service)

    async def _resolve(api_key: str | None):
        return await gateway.resolve_identity(api_key=api_key or default_api_key)

    @mcp.tool()
    async def memory_commit(
        scope: str,
        subject: str,
        predicate: str,
        value: Any,
        source: str,
        source_id: str,
        memory_type: str = "enterprise",
        idempotency_key: str | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        """Propose a governed fact commit into shared memory."""
        identity = await _resolve(api_key)
        req = CommitRequest(
            scope=scope,
            memory_type=MemoryDomain(memory_type),
            fact=FactInput(subject=subject, predicate=predicate, value=value),
            provenance=ProvenanceInput(source=source, source_id=source_id),
            idempotency_key=idempotency_key,
        )
        res = await service.commit(req, identity)
        return res.model_dump(mode="json")

    @mcp.tool()
    async def memory_query(
        scopes: list[str],
        query: str = "",
        subject: str | None = None,
        predicate: str | None = None,
        mode: str = "hybrid",
        top_k: int = 10,
        valid_as_of: str | None = None,
        recorded_as_of: str | None = None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve authorized, temporally valid memory."""
        identity = await _resolve(api_key)
        req = QueryRequest(
            scopes=scopes,
            query=query,
            subject=subject,
            predicate=predicate,
            temporal=TemporalFilter(valid_as_of=valid_as_of, recorded_as_of=recorded_as_of),
            retrieval=RetrievalOptions(mode=mode, top_k=top_k),
        )
        res = await service.query(req, identity)
        return res.model_dump(mode="json")

    @mcp.tool()
    async def memory_get(fact_id: str, api_key: str | None = None) -> dict[str, Any]:
        """Get a single fact by ID if authorized."""
        identity = await _resolve(api_key)
        res = await service.get(UUID(fact_id), identity)
        return res.model_dump(mode="json")

    @mcp.tool()
    async def memory_history(fact_id: str, api_key: str | None = None) -> dict[str, Any]:
        """Retrieve bitemporal version history for a fact."""
        identity = await _resolve(api_key)
        res = await service.history(UUID(fact_id), identity)
        return res.model_dump(mode="json")

    @mcp.tool()
    async def memory_quarantine_preview(
        target_type: str, target_id: str, reason: str, api_key: str | None = None
    ) -> dict[str, Any]:
        """Calculate lineage impact and recovery candidates before quarantine."""
        identity = await _resolve(api_key)
        req = QuarantinePreviewRequest(
            target=QuarantineTarget(type=QuarantineTargetType(target_type), id=target_id),
            reason=reason,
        )
        res = await service.quarantine_preview(req, identity)
        return res.model_dump(mode="json")

    @mcp.tool()
    async def memory_approve(
        case_id: str, plan_hash: str, approved: bool = True, api_key: str | None = None
    ) -> dict[str, Any]:
        """Approve or reject a previewed quarantine plan."""
        identity = await _resolve(api_key)
        req = ApprovalRequest(case_id=UUID(case_id), plan_hash=plan_hash, approved=approved)
        return await service.approve(req, identity)

    @mcp.tool()
    async def memory_quarantine(
        case_id: str, plan_hash: str, api_key: str | None = None
    ) -> dict[str, Any]:
        """Execute an approved quarantine plan and perform compensating recovery."""
        identity = await _resolve(api_key)
        req = QuarantineExecuteRequest(case_id=UUID(case_id), plan_hash=plan_hash)
        res = await service.quarantine(req, identity)
        return res.model_dump(mode="json")

    @mcp.tool()
    async def memory_audit(
        actor_agent_id: str | None = None,
        operation: str | None = None,
        limit: int = 50,
        api_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve tamper-evident audit receipts."""
        identity = await _resolve(api_key)
        req = AuditQueryRequest(actor_agent_id=actor_agent_id, operation=operation, limit=limit)
        recs = await service.audit(req, identity)
        return [r.model_dump(mode="json") for r in recs]

    return mcp
