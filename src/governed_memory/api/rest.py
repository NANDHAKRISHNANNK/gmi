"""FastAPI REST API exposing GMI governed memory and audit endpoints."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse
from opentelemetry import trace

from governed_memory import __version__
from governed_memory.api.gateway import UniversalGateway
from governed_memory.api.service import GovernanceService
from governed_memory.config import Settings, get_settings
from governed_memory.core.exceptions import GMIError
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import (
    ApprovalRequest,
    AuditQueryRequest,
    CommitRequest,
    QuarantineExecuteRequest,
    QuarantinePreviewRequest,
    QueryRequest,
)

tracer = trace.get_tracer("governed_memory.rest")


def create_app(
    service: GovernanceService | None = None, settings: Settings | None = None
) -> FastAPI:
    cfg = settings or get_settings()
    svc = service or GovernanceService.from_settings(cfg)
    gateway = UniversalGateway(svc)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if service is None:
            await svc.storage.close()

    app = FastAPI(title=cfg.app_name, version=__version__, lifespan=lifespan)
    app.state.service = svc
    app.state.gateway = gateway

    @app.exception_handler(GMIError)
    async def gmi_error_handler(_request: Request, exc: GMIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.error_code, "message": exc.message, "details": exc.details},
        )

    async def get_identity(
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
        x_trace_id: str | None = Header(default=None),
    ) -> VerifiedIdentity:
        bearer = None
        if authorization and authorization.lower().startswith("bearer "):
            bearer = authorization[7:].strip()
        return await gateway.resolve_identity(
            api_key=x_api_key, bearer_token=bearer, trace_id=x_trace_id
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "backend": cfg.storage_backend}

    @app.post("/v1/memory/commit")
    async def memory_commit(
        payload: CommitRequest, identity: VerifiedIdentity = Depends(get_identity)
    ):
        with tracer.start_as_current_span("gmi.memory.commit"):
            return await svc.commit(payload, identity)

    @app.post("/v1/memory/query")
    async def memory_query(
        payload: QueryRequest, identity: VerifiedIdentity = Depends(get_identity)
    ):
        with tracer.start_as_current_span("gmi.memory.query"):
            return await svc.query(payload, identity)

    @app.get("/v1/memory/{fact_id}")
    async def memory_get(fact_id: UUID, identity: VerifiedIdentity = Depends(get_identity)):
        with tracer.start_as_current_span("gmi.memory.get"):
            return await svc.get(fact_id, identity)

    @app.get("/v1/memory/{fact_id}/history")
    async def memory_history(fact_id: UUID, identity: VerifiedIdentity = Depends(get_identity)):
        with tracer.start_as_current_span("gmi.memory.history"):
            return await svc.history(fact_id, identity)

    @app.post("/v1/memory/quarantine/preview")
    async def memory_quarantine_preview(
        payload: QuarantinePreviewRequest, identity: VerifiedIdentity = Depends(get_identity)
    ):
        with tracer.start_as_current_span("gmi.memory.quarantine_preview"):
            return await svc.quarantine_preview(payload, identity)

    @app.post("/v1/memory/approve")
    async def memory_approve(
        payload: ApprovalRequest, identity: VerifiedIdentity = Depends(get_identity)
    ):
        with tracer.start_as_current_span("gmi.memory.approve"):
            return await svc.approve(payload, identity)

    @app.post("/v1/memory/quarantine")
    async def memory_quarantine(
        payload: QuarantineExecuteRequest, identity: VerifiedIdentity = Depends(get_identity)
    ):
        with tracer.start_as_current_span("gmi.memory.quarantine"):
            return await svc.quarantine(payload, identity)

    @app.get("/v1/audit")
    async def memory_audit(
        actor_agent_id: str | None = None,
        operation: str | None = None,
        limit: int = 50,
        identity: VerifiedIdentity = Depends(get_identity),
    ) -> list[Any]:
        req = AuditQueryRequest(actor_agent_id=actor_agent_id, operation=operation, limit=limit)
        with tracer.start_as_current_span("gmi.memory.audit"):
            return await svc.audit(req, identity)

    return app
