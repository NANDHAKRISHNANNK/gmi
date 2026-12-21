"""Write Engine implementing Flow A (memory.commit) with bitemporal versioning and outbox."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

from governed_memory.core.exceptions import (
    ConflictRejectedError,
    IdempotencyMismatchError,
    NotFoundError,
)
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import (
    CommitRequest,
    CommitResult,
    ConflictStrategy,
    FactStatus,
    LineageRelation,
)
from governed_memory.core.provenance import compute_logical_key, compute_request_hash
from governed_memory.core.temporal import ensure_utc
from governed_memory.engines.conflict_engine import ConflictEngine
from governed_memory.security.authorization import AuthorizationEngine
from governed_memory.security.trust import TrustEvaluationEngine
from governed_memory.storage.interfaces import StorageBackend


class WriteEngine:
    """Processes governed memory commits atomically within a single canonical transaction."""

    def __init__(
        self,
        *,
        storage: StorageBackend,
        authz: AuthorizationEngine,
        trust: TrustEvaluationEngine,
        conflict: ConflictEngine,
    ) -> None:
        self._storage = storage
        self._authz = authz
        self._trust = trust
        self._conflict = conflict

    async def commit(self, request: CommitRequest, identity: VerifiedIdentity) -> CommitResult:
        req_dict = request.model_dump(mode="json")
        req_hash = compute_request_hash(req_dict)

        async with self._storage.transaction() as session:
            # 1. Idempotency check
            if request.idempotency_key:
                cached = await session.get_idempotency(
                    identity.tenant_id, identity.agent_id, request.idempotency_key
                )
                if cached:
                    if cached["request_hash"] != req_hash:
                        raise IdempotencyMismatchError(
                            "Idempotency key reused with different payload",
                            details={"idempotency_key": request.idempotency_key},
                        )
                    return CommitResult.model_validate(cached["response_payload"])

            # 2. Scope lookup & authorization
            scope = await session.get_scope(identity.tenant_id, request.scope)
            if not scope:
                raise NotFoundError(f"Scope '{request.scope}' not found")

            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            abac_pol = await session.get_active_policy(identity.tenant_id, "abac")
            try:
                self._authz.authorize_action(
                    identity=identity,
                    action="memory:commit",
                    scope_name=request.scope,
                    scope_meta=scope,
                    rbac_policy=rbac_pol["rules"] if rbac_pol else None,
                    abac_policy=abac_pol["rules"] if abac_pol else None,
                )
            except Exception as exc:
                await session.append_audit_receipt(
                    {
                        "receipt_id": uuid4(),
                        "tenant_id": identity.tenant_id,
                        "trace_id": identity.trace_id,
                        "actor_agent_id": identity.agent_id,
                        "operation": "memory.commit",
                        "decision": "denied",
                        "scope_names": [request.scope],
                        "fact_ids": [],
                        "policy_snapshot": {"reason": str(exc)},
                    }
                )
                raise

            # 3. Trust evaluation
            trust_pol = await session.get_active_policy(identity.tenant_id, "trust")
            trust_decision = self._trust.evaluate(
                identity=identity,
                memory_type=request.memory_type,
                provenance=request.provenance,
                scope_min_trust=int(scope.get("min_trust_for_active", 50)),
                trust_policy=trust_pol["rules"] if trust_pol else None,
            )

            tx_now = datetime.now(UTC)
            valid_from = ensure_utc(request.fact.valid_from) or tx_now
            valid_to = ensure_utc(request.fact.valid_to)

            logical_key = compute_logical_key(
                tenant_id=identity.tenant_id,
                scope_id=scope["scope_id"],
                memory_type=request.memory_type.value,
                subject_key=request.fact.subject,
                predicate=request.fact.predicate,
            )

            # 4. Acquire transaction-level lock on logical key
            await session.acquire_logical_key_lock(identity.tenant_id, logical_key)
            existing_active = await session.find_active_facts_for_key(
                identity.tenant_id, logical_key
            )
            next_version = (await session.get_max_version(identity.tenant_id, logical_key)) + 1

            conflict_pol = await session.get_active_policy(identity.tenant_id, "conflict")
            strategy = request.conflict_policy_override or ConflictStrategy(
                (conflict_pol["rules"].get("default_strategy") if conflict_pol else None)
                or scope.get("default_conflict_policy", "supersede")
            )

            # If trust is reject or pending_review, do not overwrite active enterprise facts
            if trust_decision.outcome == "reject":
                fact_id = uuid4()
                event_id = uuid4()
                await self._persist_fact_and_metadata(
                    session=session,
                    fact_id=fact_id,
                    logical_key=logical_key,
                    identity=identity,
                    scope=scope,
                    request=request,
                    status=FactStatus.REJECTED,
                    source_authority=trust_decision.source_authority,
                    valid_from=valid_from,
                    valid_to=valid_to,
                    tx_now=tx_now,
                    version=next_version,
                    supersedes_id=None,
                    event_id=event_id,
                    event_type="FACT_REJECTED",
                    audit_decision="denied",
                    reason=trust_decision.reason,
                    emit_outbox=False,
                )
                raise ConflictRejectedError(
                    trust_decision.reason, details={"fact_id": str(fact_id)}
                )

            if trust_decision.outcome == "pending_review":
                fact_id = uuid4()
                event_id = uuid4()
                await self._persist_fact_and_metadata(
                    session=session,
                    fact_id=fact_id,
                    logical_key=logical_key,
                    identity=identity,
                    scope=scope,
                    request=request,
                    status=FactStatus.PENDING_REVIEW,
                    source_authority=trust_decision.source_authority,
                    valid_from=valid_from,
                    valid_to=valid_to,
                    tx_now=tx_now,
                    version=next_version,
                    supersedes_id=None,
                    event_id=event_id,
                    event_type="FACT_PENDING_REVIEW",
                    audit_decision="pending_review",
                    reason=trust_decision.reason,
                    emit_outbox=False,
                )
                result = CommitResult(
                    status="pending_review",
                    fact_id=fact_id,
                    version=next_version,
                    event_id=event_id,
                    provenance_recorded=True,
                    conflict_resolution=trust_decision.reason,
                )
                if request.idempotency_key:
                    await session.save_idempotency(
                        identity.tenant_id,
                        identity.agent_id,
                        request.idempotency_key,
                        req_hash,
                        result.model_dump(mode="json"),
                    )
                return result

            # 5. Deterministic conflict detection
            c_decision = self._conflict.evaluate(
                incoming_value=request.fact.value,
                incoming_valid_from=valid_from,
                incoming_valid_to=valid_to,
                incoming_authority=trust_decision.source_authority,
                existing_active=existing_active,
                strategy=strategy,
            )

            if c_decision.action == "reject":
                fact_id = uuid4()
                event_id = uuid4()
                await self._persist_fact_and_metadata(
                    session=session,
                    fact_id=fact_id,
                    logical_key=logical_key,
                    identity=identity,
                    scope=scope,
                    request=request,
                    status=FactStatus.REJECTED,
                    source_authority=trust_decision.source_authority,
                    valid_from=valid_from,
                    valid_to=valid_to,
                    tx_now=tx_now,
                    version=next_version,
                    supersedes_id=None,
                    event_id=event_id,
                    event_type="FACT_REJECTED",
                    audit_decision="denied",
                    reason=c_decision.reason,
                    emit_outbox=False,
                )
                raise ConflictRejectedError(c_decision.reason, details={"fact_id": str(fact_id)})

            # Close superseded versions in system time
            supersedes_id: UUID | None = None
            for old_id in c_decision.supersede_fact_ids:
                supersedes_id = old_id
                await session.close_system_version(
                    identity.tenant_id, old_id, system_to=tx_now, new_status=FactStatus.SUPERSEDED
                )
                await session.insert_outbox_event(
                    {
                        "outbox_id": uuid4(),
                        "tenant_id": identity.tenant_id,
                        "aggregate_type": "memory_fact",
                        "aggregate_id": old_id,
                        "event_type": "FACT_DEACTIVATED",
                        "payload": {"fact_id": str(old_id), "status": FactStatus.SUPERSEDED.value},
                        "idempotency_key": f"deactivate:{old_id}:{tx_now.timestamp()}",
                    }
                )

            fact_id = uuid4()
            event_id = uuid4()
            await self._persist_fact_and_metadata(
                session=session,
                fact_id=fact_id,
                logical_key=logical_key,
                identity=identity,
                scope=scope,
                request=request,
                status=c_decision.new_status,
                source_authority=trust_decision.source_authority,
                valid_from=valid_from,
                valid_to=valid_to,
                tx_now=tx_now,
                version=next_version,
                supersedes_id=supersedes_id,
                event_id=event_id,
                event_type="FACT_COMMITTED"
                if c_decision.new_status == FactStatus.ACTIVE
                else "FACT_QUARANTINED",
                audit_decision="allowed"
                if c_decision.new_status == FactStatus.ACTIVE
                else "quarantined",
                reason=c_decision.reason,
                emit_outbox=(c_decision.new_status == FactStatus.ACTIVE),
            )

            for old_id in c_decision.supersede_fact_ids:
                await session.insert_lineage_edge(
                    identity.tenant_id, old_id, fact_id, LineageRelation.SUPERSEDES.value
                )

            result = CommitResult(
                status="committed"
                if c_decision.new_status == FactStatus.ACTIVE
                else c_decision.new_status.value,
                fact_id=fact_id,
                version=next_version,
                event_id=event_id,
                provenance_recorded=True,
                conflict_resolution=c_decision.reason,
                superseded_fact_ids=c_decision.supersede_fact_ids,
            )
            if request.idempotency_key:
                await session.save_idempotency(
                    identity.tenant_id,
                    identity.agent_id,
                    request.idempotency_key,
                    req_hash,
                    result.model_dump(mode="json"),
                )
            return result

    async def _persist_fact_and_metadata(
        self,
        *,
        session,
        fact_id: UUID,
        logical_key: str,
        identity: VerifiedIdentity,
        scope: dict,
        request: CommitRequest,
        status: FactStatus,
        source_authority: int,
        valid_from: datetime,
        valid_to: datetime | None,
        tx_now: datetime,
        version: int,
        supersedes_id: UUID | None,
        event_id: UUID,
        event_type: str,
        audit_decision: str,
        reason: str,
        emit_outbox: bool,
    ) -> None:
        canonical_text = request.fact.canonical_text or (
            f"{request.fact.subject} {request.fact.predicate} "
            f"{json.dumps(request.fact.value, default=str)}"
        )
        await session.insert_fact(
            {
                "fact_id": fact_id,
                "logical_key": logical_key,
                "tenant_id": identity.tenant_id,
                "scope_id": scope["scope_id"],
                "memory_type": request.memory_type.value,
                "subject_key": request.fact.subject,
                "predicate": request.fact.predicate,
                "object_value": request.fact.value,
                "canonical_text": canonical_text,
                "status": status.value,
                "confidence_score": request.fact.confidence_score,
                "source_authority": source_authority,
                "valid_from": valid_from,
                "valid_to": valid_to,
                "system_from": tx_now,
                "system_to": None,
                "version": version,
                "supersedes_id": supersedes_id,
                "recovered_from_id": None,
                "created_by": identity.agent_id,
                "created_at": tx_now,
            }
        )
        await session.insert_source(
            {
                "source_id": uuid4(),
                "tenant_id": identity.tenant_id,
                "fact_id": fact_id,
                "source_system": request.provenance.source,
                "external_source_id": request.provenance.source_id,
                "agent_id": identity.agent_id,
                "reviewer_id": request.provenance.reviewer_id,
                "evidence_uri": request.provenance.evidence_uri,
                "metadata": request.provenance.metadata,
            }
        )
        for parent_id in request.provenance.parent_fact_ids:
            await session.insert_lineage_edge(
                identity.tenant_id, parent_id, fact_id, LineageRelation.DERIVED_FROM.value
            )
        await session.insert_memory_event(
            {
                "event_id": event_id,
                "tenant_id": identity.tenant_id,
                "fact_id": fact_id,
                "event_type": event_type,
                "actor_id": identity.agent_id,
                "payload": {"status": status.value, "version": version, "reason": reason},
            }
        )
        if emit_outbox:
            await session.insert_outbox_event(
                {
                    "outbox_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "aggregate_type": "memory_fact",
                    "aggregate_id": fact_id,
                    "event_type": "FACT_UPSERTED",
                    "payload": {
                        "fact_id": str(fact_id),
                        "scope_id": str(scope["scope_id"]),
                        "status": status.value,
                        "canonical_text": canonical_text,
                    },
                    "idempotency_key": f"upsert:{fact_id}:v{version}",
                }
            )
        await session.append_audit_receipt(
            {
                "receipt_id": uuid4(),
                "tenant_id": identity.tenant_id,
                "trace_id": identity.trace_id,
                "actor_agent_id": identity.agent_id,
                "operation": "memory.commit",
                "decision": audit_decision,
                "scope_names": [request.scope],
                "fact_ids": [str(fact_id)],
                "policy_snapshot": {"reason": reason, "source": request.provenance.source},
            }
        )
