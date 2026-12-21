"""Read Engine implementing Flow B (memory.query, memory.get, memory.history)."""

from __future__ import annotations

from uuid import UUID, uuid4

from governed_memory.core.exceptions import AuthorizationError, NotFoundError
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import (
    FactHistoryResult,
    FactRecord,
    FactStatus,
    QueryRequest,
    QueryResult,
)
from governed_memory.core.provenance import compute_logical_key
from governed_memory.security.authorization import AuthorizationEngine
from governed_memory.storage.interfaces import EmbeddingProvider, StorageBackend


class ReadEngine:
    """Retrieves authorized, temporally valid memory with canonical revalidation and masking."""

    def __init__(
        self,
        *,
        storage: StorageBackend,
        authz: AuthorizationEngine,
        embedder: EmbeddingProvider,
    ) -> None:
        self._storage = storage
        self._authz = authz
        self._embedder = embedder

    async def query(self, request: QueryRequest, identity: VerifiedIdentity) -> QueryResult:
        query_vec: list[float] | None = None
        if request.retrieval.mode in ("semantic", "hybrid") and request.query:
            query_vec = await self._embedder.embed_text(request.query)

        async with self._storage.transaction() as session:
            scopes_map = await session.get_scopes_map(identity.tenant_id)
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            abac_pol = await session.get_active_policy(identity.tenant_id, "abac")
            masking_pol = await session.get_active_policy(identity.tenant_id, "masking")

            # Step 1: Authorization pre-filter BEFORE any retrieval
            permitted_scopes = self._authz.resolve_permitted_scopes(
                identity=identity,
                requested_scopes=request.scopes,
                available_scopes=scopes_map,
                action="memory:query",
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
                abac_policy=abac_pol["rules"] if abac_pol else None,
            )

            if not permitted_scopes:
                await session.append_audit_receipt(
                    {
                        "receipt_id": uuid4(),
                        "tenant_id": identity.tenant_id,
                        "trace_id": identity.trace_id,
                        "actor_agent_id": identity.agent_id,
                        "operation": "memory.query",
                        "decision": "denied",
                        "scope_names": request.scopes,
                        "fact_ids": [],
                        "policy_snapshot": {"reason": "no_permitted_scopes"},
                    }
                )
                raise AuthorizationError(
                    "No permitted scopes for query", details={"scopes": request.scopes}
                )

            allowed_scope_ids = [s["scope_id"] for s in permitted_scopes]
            allowed_scope_names = [s["name"] for s in permitted_scopes]

            # Step 2: Retrieval against permitted scopes & bitemporal filter
            candidates = await session.query_facts(
                tenant_id=identity.tenant_id,
                allowed_scope_ids=allowed_scope_ids,
                query_text=request.query,
                subject=request.subject,
                predicate=request.predicate,
                valid_as_of=request.temporal.valid_as_of,
                recorded_as_of=request.temporal.recorded_as_of,
                query_embedding=query_vec,
                mode=request.retrieval.mode,
                top_k=request.retrieval.top_k,
            )

            # Step 3: Canonical status revalidation & field masking
            verified: list[FactRecord] = []
            for cand in candidates:
                if request.temporal.recorded_as_of is None and cand.status != FactStatus.ACTIVE:
                    continue
                if cand.status in (
                    FactStatus.QUARANTINED,
                    FactStatus.REVOKED,
                    FactStatus.REJECTED,
                    FactStatus.PENDING_REVIEW,
                ):
                    continue
                if not request.include_provenance:
                    cand = cand.model_copy(update={"provenance": None})
                masked = self._authz.apply_field_masking(
                    cand, identity, masking_pol["rules"] if masking_pol else None
                )
                verified.append(masked)

            await session.append_audit_receipt(
                {
                    "receipt_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "trace_id": identity.trace_id,
                    "actor_agent_id": identity.agent_id,
                    "operation": "memory.query",
                    "decision": "allowed",
                    "scope_names": allowed_scope_names,
                    "fact_ids": [str(f.fact_id) for f in verified],
                    "policy_snapshot": {
                        "mode": request.retrieval.mode,
                        "top_k": request.retrieval.top_k,
                    },
                }
            )
            return QueryResult(facts=verified, total=len(verified), trace_id=identity.trace_id)

    async def get_fact(self, fact_id: UUID, identity: VerifiedIdentity) -> FactRecord:
        async with self._storage.transaction() as session:
            fact = await session.get_fact_by_id(identity.tenant_id, fact_id)
            if not fact:
                raise NotFoundError(f"Fact {fact_id} not found")

            scopes_map = await session.get_scopes_map(identity.tenant_id)
            scope_meta = scopes_map.get(fact.scope_name)
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            abac_pol = await session.get_active_policy(identity.tenant_id, "abac")
            masking_pol = await session.get_active_policy(identity.tenant_id, "masking")

            self._authz.authorize_action(
                identity=identity,
                action="memory:get",
                scope_name=fact.scope_name,
                scope_meta=scope_meta,
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
                abac_policy=abac_pol["rules"] if abac_pol else None,
            )

            if (
                fact.status in (FactStatus.QUARANTINED, FactStatus.REVOKED, FactStatus.REJECTED)
                and "admin" not in identity.roles
                and "auditor" not in identity.roles
            ):
                raise NotFoundError(f"Fact {fact_id} is not available")

            masked = self._authz.apply_field_masking(
                fact, identity, masking_pol["rules"] if masking_pol else None
            )
            await session.append_audit_receipt(
                {
                    "receipt_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "trace_id": identity.trace_id,
                    "actor_agent_id": identity.agent_id,
                    "operation": "memory.get",
                    "decision": "allowed",
                    "scope_names": [fact.scope_name],
                    "fact_ids": [str(fact.fact_id)],
                    "policy_snapshot": {},
                }
            )
            return masked

    async def get_history(self, fact_id: UUID, identity: VerifiedIdentity) -> FactHistoryResult:
        async with self._storage.transaction() as session:
            fact = await session.get_fact_by_id(identity.tenant_id, fact_id)
            if not fact:
                raise NotFoundError(f"Fact {fact_id} not found")

            scopes_map = await session.get_scopes_map(identity.tenant_id)
            scope_meta = scopes_map.get(fact.scope_name)
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            abac_pol = await session.get_active_policy(identity.tenant_id, "abac")
            masking_pol = await session.get_active_policy(identity.tenant_id, "masking")

            self._authz.authorize_action(
                identity=identity,
                action="memory:history",
                scope_name=fact.scope_name,
                scope_meta=scope_meta,
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
                abac_policy=abac_pol["rules"] if abac_pol else None,
            )

            logical_key = compute_logical_key(
                tenant_id=identity.tenant_id,
                scope_id=fact.scope_id,
                memory_type=fact.memory_type.value,
                subject_key=fact.subject,
                predicate=fact.predicate,
            )
            versions = await session.get_fact_history(identity.tenant_id, logical_key)
            masked_versions = [
                self._authz.apply_field_masking(
                    v, identity, masking_pol["rules"] if masking_pol else None
                )
                for v in versions
            ]

            await session.append_audit_receipt(
                {
                    "receipt_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "trace_id": identity.trace_id,
                    "actor_agent_id": identity.agent_id,
                    "operation": "memory.history",
                    "decision": "allowed",
                    "scope_names": [fact.scope_name],
                    "fact_ids": [str(v.fact_id) for v in masked_versions],
                    "policy_snapshot": {},
                }
            )
            return FactHistoryResult(logical_key=logical_key, versions=masked_versions)
