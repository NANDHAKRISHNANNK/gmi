"""Storage protocol interfaces decoupling governance engines from physical backends."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from governed_memory.core.models import AuditReceiptRecord, FactRecord, FactStatus


class EmbeddingProvider(Protocol):
    dim: int

    async def embed_text(self, text: str) -> list[float]: ...


class ObjectStore(Protocol):
    async def put_evidence(
        self, key: str, content: bytes, content_type: str = "application/json"
    ) -> str: ...
    async def get_evidence(self, key: str) -> bytes | None: ...


class StorageSession(Protocol):
    """Transactional unit-of-work exposing repositories within a single DB transaction."""

    async def get_tenant(self, tenant_id: UUID) -> dict[str, Any] | None: ...
    async def create_tenant(
        self, tenant_id: UUID, name: str, status: str = "active"
    ) -> dict[str, Any]: ...
    async def create_fleet(
        self, fleet_id: UUID, tenant_id: UUID, name: str, environment: str = "production"
    ) -> dict[str, Any]: ...
    async def get_agent_by_id(self, agent_id: str) -> dict[str, Any] | None: ...
    async def get_agent_by_credential_hash(self, credential_hash: str) -> dict[str, Any] | None: ...
    async def register_agent(self, agent: dict[str, Any]) -> dict[str, Any]: ...
    async def update_agent_status(self, tenant_id: UUID, agent_id: str, status: str) -> None: ...

    async def get_scope(self, tenant_id: UUID, name: str) -> dict[str, Any] | None: ...
    async def get_scopes_map(self, tenant_id: UUID) -> dict[str, dict[str, Any]]: ...
    async def create_scope(self, scope: dict[str, Any]) -> dict[str, Any]: ...

    async def get_active_policy(
        self, tenant_id: UUID, policy_type: str
    ) -> dict[str, Any] | None: ...
    async def upsert_policy(self, policy: dict[str, Any]) -> dict[str, Any]: ...

    # Concurrency & Idempotency
    async def acquire_logical_key_lock(self, tenant_id: UUID, logical_key: str) -> None: ...
    async def get_idempotency(
        self, tenant_id: UUID, agent_id: str, key: str
    ) -> dict[str, Any] | None: ...
    async def save_idempotency(
        self,
        tenant_id: UUID,
        agent_id: str,
        key: str,
        request_hash: str,
        response_payload: dict[str, Any],
    ) -> None: ...

    # Canonical Facts & Bitemporal
    async def find_active_facts_for_key(
        self, tenant_id: UUID, logical_key: str
    ) -> list[FactRecord]: ...
    async def get_max_version(self, tenant_id: UUID, logical_key: str) -> int: ...
    async def insert_fact(self, fact: dict[str, Any]) -> FactRecord: ...
    async def close_system_version(
        self,
        tenant_id: UUID,
        fact_id: UUID,
        system_to: datetime,
        new_status: FactStatus,
        valid_to: datetime | None = None,
    ) -> None: ...
    async def update_fact_status(
        self, tenant_id: UUID, fact_id: UUID, new_status: FactStatus
    ) -> None: ...
    async def get_fact_by_id(self, tenant_id: UUID, fact_id: UUID) -> FactRecord | None: ...
    async def get_fact_history(self, tenant_id: UUID, logical_key: str) -> list[FactRecord]: ...
    async def get_facts_by_ids(self, tenant_id: UUID, fact_ids: list[UUID]) -> list[FactRecord]: ...
    async def query_facts(
        self,
        *,
        tenant_id: UUID,
        allowed_scope_ids: list[UUID],
        query_text: str,
        subject: str | None,
        predicate: str | None,
        valid_as_of: datetime | None,
        recorded_as_of: datetime | None,
        query_embedding: list[float] | None,
        mode: str,
        top_k: int,
    ) -> list[FactRecord]: ...

    # Provenance & Lineage
    async def insert_source(self, source: dict[str, Any]) -> None: ...
    async def insert_lineage_edge(
        self, tenant_id: UUID, parent_fact_id: UUID, child_fact_id: UUID, relation_type: str
    ) -> None: ...
    async def find_seed_facts_for_quarantine(
        self, tenant_id: UUID, target_type: str, target_id: str
    ) -> list[FactRecord]: ...
    async def find_descendant_fact_ids(
        self, tenant_id: UUID, seed_fact_ids: list[UUID]
    ) -> list[UUID]: ...
    async def find_previous_version(self, tenant_id: UUID, fact_id: UUID) -> FactRecord | None: ...

    # Quarantine Cases
    async def create_quarantine_case(self, case: dict[str, Any]) -> dict[str, Any]: ...
    async def get_quarantine_case(
        self, tenant_id: UUID, case_id: UUID
    ) -> dict[str, Any] | None: ...
    async def update_quarantine_case(
        self,
        tenant_id: UUID,
        case_id: UUID,
        *,
        status: str,
        approved_by: str | None = None,
        executed_at: datetime | None = None,
    ) -> None: ...

    # Events, Outbox & Audit
    async def insert_memory_event(self, event: dict[str, Any]) -> None: ...
    async def insert_outbox_event(self, outbox: dict[str, Any]) -> None: ...
    async def claim_pending_outbox(self, limit: int = 20) -> list[dict[str, Any]]: ...
    async def mark_outbox_processed(self, outbox_id: UUID) -> None: ...
    async def mark_outbox_failed(
        self, outbox_id: UUID, error: str, next_retry_at: datetime, dead_letter: bool
    ) -> None: ...

    async def append_audit_receipt(self, receipt: dict[str, Any]) -> AuditReceiptRecord: ...
    async def query_audit_receipts(
        self,
        tenant_id: UUID,
        actor_agent_id: str | None = None,
        operation: str | None = None,
        limit: int = 50,
    ) -> list[AuditReceiptRecord]: ...

    # Vector Projection (Derived)
    async def upsert_fact_embedding(
        self, fact_id: UUID, tenant_id: UUID, scope_id: UUID, status: str, embedding: list[float]
    ) -> None: ...
    async def update_embedding_status(self, fact_id: UUID, status: str) -> None: ...


class StorageBackend(Protocol):
    @asynccontextmanager
    def transaction(self) -> AsyncIterator[StorageSession]: ...

    @asynccontextmanager
    def readonly(self) -> AsyncIterator[StorageSession]: ...

    async def close(self) -> None: ...
