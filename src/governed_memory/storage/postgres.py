"""PostgreSQL + pgvector canonical storage backend."""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from governed_memory.core.events import compute_audit_hash
from governed_memory.core.models import (
    AuditReceiptRecord,
    FactRecord,
    FactStatus,
    MemoryDomain,
    ProvenanceRecord,
)


def _vector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.8f}" for x in vec) + "]"


def _row_to_fact(row: Any) -> FactRecord:
    m = row._mapping
    prov = None
    if m.get("source_system"):
        prov = ProvenanceRecord(
            source=m["source_system"],
            source_id=m["external_source_id"],
            agent_id=m["source_agent_id"],
            reviewer_id=m.get("reviewer_id"),
            evidence_uri=m.get("evidence_uri"),
            metadata=m.get("source_metadata") or {},
        )
    return FactRecord(
        fact_id=m["fact_id"],
        tenant_id=m["tenant_id"],
        scope_id=m["scope_id"],
        scope_name=m.get("scope_name", ""),
        memory_type=MemoryDomain(m["memory_type"]),
        subject=m["subject_key"],
        predicate=m["predicate"],
        value=m["object_value"],
        canonical_text=m["canonical_text"],
        status=FactStatus(m["status"]),
        confidence_score=float(m["confidence_score"])
        if m["confidence_score"] is not None
        else None,
        source_authority=int(m["source_authority"]),
        valid_from=m["valid_from"],
        valid_to=m["valid_to"],
        system_from=m["system_from"],
        system_to=m["system_to"],
        version=int(m["version"]),
        supersedes_id=m["supersedes_id"],
        recovered_from_id=m["recovered_from_id"],
        created_by=m["created_by"],
        created_at=m["created_at"],
        score=float(m["score"]) if "score" in m and m["score"] is not None else None,
        provenance=prov,
    )


class PostgresStorageSession:
    """Transactional session backed by PostgreSQL + pgvector."""

    def __init__(self, session: AsyncSession) -> None:
        self._s = session

    async def get_tenant(self, tenant_id: UUID) -> dict[str, Any] | None:
        res = await self._s.execute(
            text("SELECT tenant_id, name, status, created_at FROM tenants WHERE tenant_id = :tid"),
            {"tid": tenant_id},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def create_tenant(
        self, tenant_id: UUID, name: str, status: str = "active"
    ) -> dict[str, Any]:
        await self._s.execute(
            text("INSERT INTO tenants (tenant_id, name, status) VALUES (:tid, :name, :status)"),
            {"tid": tenant_id, "name": name, "status": status},
        )
        return {"tenant_id": tenant_id, "name": name, "status": status}

    async def create_fleet(
        self, fleet_id: UUID, tenant_id: UUID, name: str, environment: str = "production"
    ) -> dict[str, Any]:
        await self._s.execute(
            text(
                "INSERT INTO fleets (fleet_id, tenant_id, name, environment) "
                "VALUES (:fid, :tid, :name, :env)"
            ),
            {"fid": fleet_id, "tid": tenant_id, "name": name, "env": environment},
        )
        return {
            "fleet_id": fleet_id,
            "tenant_id": tenant_id,
            "name": name,
            "environment": environment,
        }

    async def get_agent_by_id(self, agent_id: str) -> dict[str, Any] | None:
        res = await self._s.execute(
            text("SELECT * FROM agents WHERE agent_id = :aid"),
            {"aid": agent_id},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def get_agent_by_credential_hash(self, credential_hash: str) -> dict[str, Any] | None:
        res = await self._s.execute(
            text("SELECT * FROM agents WHERE credential_hash = :ch"),
            {"ch": credential_hash},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def register_agent(self, agent: dict[str, Any]) -> dict[str, Any]:
        await self._s.execute(
            text(
                """
                INSERT INTO agents (
                    agent_id, tenant_id, fleet_id, name, roles, attributes,
                    trust_level, credential_hash, allowed_scopes, status
                ) VALUES (
                    :agent_id, :tenant_id, :fleet_id, :name, CAST(:roles AS JSONB), CAST(:attributes AS JSONB),
                    :trust_level, :credential_hash, CAST(:allowed_scopes AS JSONB), :status
                )
                """
            ),
            {
                **agent,
                "roles": json.dumps(agent.get("roles", [])),
                "attributes": json.dumps(agent.get("attributes", {})),
                "allowed_scopes": json.dumps(agent.get("allowed_scopes", [])),
            },
        )
        return agent

    async def update_agent_status(self, tenant_id: UUID, agent_id: str, status: str) -> None:
        await self._s.execute(
            text("UPDATE agents SET status = :st WHERE tenant_id = :tid AND agent_id = :aid"),
            {"st": status, "tid": tenant_id, "aid": agent_id},
        )

    async def get_scope(self, tenant_id: UUID, name: str) -> dict[str, Any] | None:
        res = await self._s.execute(
            text("SELECT * FROM scopes WHERE tenant_id = :tid AND name = :name"),
            {"tid": tenant_id, "name": name},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def get_scopes_map(self, tenant_id: UUID) -> dict[str, dict[str, Any]]:
        res = await self._s.execute(
            text("SELECT * FROM scopes WHERE tenant_id = :tid"), {"tid": tenant_id}
        )
        return {row._mapping["name"]: dict(row._mapping) for row in res.fetchall()}

    async def create_scope(self, scope: dict[str, Any]) -> dict[str, Any]:
        await self._s.execute(
            text(
                """
                INSERT INTO scopes (
                    scope_id, tenant_id, name, memory_domain, classification,
                    default_conflict_policy, min_trust_for_active
                ) VALUES (
                    :scope_id, :tenant_id, :name, :memory_domain, :classification,
                    :default_conflict_policy, :min_trust_for_active
                )
                """
            ),
            scope,
        )
        return scope

    async def get_active_policy(self, tenant_id: UUID, policy_type: str) -> dict[str, Any] | None:
        res = await self._s.execute(
            text(
                """
                SELECT * FROM policies
                WHERE tenant_id = :tid AND policy_type = :ptype AND is_active = TRUE
                ORDER BY version DESC LIMIT 1
                """
            ),
            {"tid": tenant_id, "ptype": policy_type},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def upsert_policy(self, policy: dict[str, Any]) -> dict[str, Any]:
        await self._s.execute(
            text(
                "UPDATE policies SET is_active = FALSE WHERE tenant_id = :tid AND policy_type = :ptype"
            ),
            {"tid": policy["tenant_id"], "ptype": policy["policy_type"]},
        )
        await self._s.execute(
            text(
                """
                INSERT INTO policies (
                    policy_id, tenant_id, version, policy_type, rules, signature, issued_at, expires_at, is_active
                ) VALUES (
                    :policy_id, :tenant_id, :version, :policy_type, CAST(:rules AS JSONB),
                    :signature, :issued_at, :expires_at, TRUE
                )
                """
            ),
            {
                **policy,
                "rules": json.dumps(policy["rules"]),
            },
        )
        return policy

    async def acquire_logical_key_lock(self, tenant_id: UUID, logical_key: str) -> None:
        digest = hashlib.sha256(f"{tenant_id}:{logical_key}".encode()).digest()
        lock_id = int.from_bytes(digest[:8], "big", signed=True)
        await self._s.execute(text("SELECT pg_advisory_xact_lock(:lid)"), {"lid": lock_id})

    async def get_idempotency(
        self, tenant_id: UUID, agent_id: str, key: str
    ) -> dict[str, Any] | None:
        res = await self._s.execute(
            text(
                "SELECT request_hash, response_payload FROM idempotency_keys "
                "WHERE tenant_id = :tid AND agent_id = :aid AND idempotency_key = :k"
            ),
            {"tid": tenant_id, "aid": agent_id, "k": key},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def save_idempotency(
        self,
        tenant_id: UUID,
        agent_id: str,
        key: str,
        request_hash: str,
        response_payload: dict[str, Any],
    ) -> None:
        await self._s.execute(
            text(
                """
                INSERT INTO idempotency_keys (tenant_id, agent_id, idempotency_key, request_hash, response_payload)
                VALUES (:tid, :aid, :k, :rh, CAST(:rp AS JSONB))
                ON CONFLICT DO NOTHING
                """
            ),
            {
                "tid": tenant_id,
                "aid": agent_id,
                "k": key,
                "rh": request_hash,
                "rp": json.dumps(response_payload),
            },
        )

    async def find_active_facts_for_key(
        self, tenant_id: UUID, logical_key: str
    ) -> list[FactRecord]:
        res = await self._s.execute(
            text(
                """
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                WHERE f.tenant_id = :tid AND f.logical_key = :lk
                  AND f.status = 'active' AND f.system_to IS NULL
                FOR UPDATE OF f
                """
            ),
            {"tid": tenant_id, "lk": logical_key},
        )
        return [_row_to_fact(r) for r in res.fetchall()]

    async def get_max_version(self, tenant_id: UUID, logical_key: str) -> int:
        res = await self._s.execute(
            text(
                "SELECT COALESCE(MAX(version), 0) FROM memory_facts WHERE tenant_id = :tid AND logical_key = :lk"
            ),
            {"tid": tenant_id, "lk": logical_key},
        )
        return int(res.scalar_one())

    async def insert_fact(self, fact: dict[str, Any]) -> FactRecord:
        await self._s.execute(
            text(
                """
                INSERT INTO memory_facts (
                    fact_id, logical_key, tenant_id, scope_id, memory_type,
                    subject_key, predicate, object_value, canonical_text, status,
                    confidence_score, source_authority, valid_from, valid_to,
                    system_from, system_to, version, supersedes_id, recovered_from_id, created_by
                ) VALUES (
                    :fact_id, :logical_key, :tenant_id, :scope_id, :memory_type,
                    :subject_key, :predicate, CAST(:object_value AS JSONB), :canonical_text, :status,
                    :confidence_score, :source_authority, :valid_from, :valid_to,
                    :system_from, :system_to, :version, :supersedes_id, :recovered_from_id, :created_by
                )
                """
            ),
            {
                **fact,
                "object_value": json.dumps(fact["object_value"]),
            },
        )
        rec = await self.get_fact_by_id(fact["tenant_id"], fact["fact_id"])
        assert rec is not None
        return rec

    async def close_system_version(
        self,
        tenant_id: UUID,
        fact_id: UUID,
        system_to: datetime,
        new_status: FactStatus,
        valid_to: datetime | None = None,
    ) -> None:
        await self._s.execute(
            text(
                """
                UPDATE memory_facts
                SET system_to = :sys_to,
                    status = :st,
                    valid_to = COALESCE(:vto, valid_to)
                WHERE tenant_id = :tid AND fact_id = :fid
                """
            ),
            {
                "sys_to": system_to,
                "st": new_status.value,
                "vto": valid_to,
                "tid": tenant_id,
                "fid": fact_id,
            },
        )

    async def update_fact_status(
        self, tenant_id: UUID, fact_id: UUID, new_status: FactStatus
    ) -> None:
        await self._s.execute(
            text("UPDATE memory_facts SET status = :st WHERE tenant_id = :tid AND fact_id = :fid"),
            {"st": new_status.value, "tid": tenant_id, "fid": fact_id},
        )

    async def get_fact_by_id(self, tenant_id: UUID, fact_id: UUID) -> FactRecord | None:
        res = await self._s.execute(
            text(
                """
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                WHERE f.tenant_id = :tid AND f.fact_id = :fid
                """
            ),
            {"tid": tenant_id, "fid": fact_id},
        )
        row = res.first()
        return _row_to_fact(row) if row else None

    async def get_fact_history(self, tenant_id: UUID, logical_key: str) -> list[FactRecord]:
        res = await self._s.execute(
            text(
                """
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                WHERE f.tenant_id = :tid AND f.logical_key = :lk
                ORDER BY f.version ASC
                """
            ),
            {"tid": tenant_id, "lk": logical_key},
        )
        return [_row_to_fact(r) for r in res.fetchall()]

    async def get_facts_by_ids(self, tenant_id: UUID, fact_ids: list[UUID]) -> list[FactRecord]:
        if not fact_ids:
            return []
        res = await self._s.execute(
            text(
                """
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                WHERE f.tenant_id = :tid AND f.fact_id = ANY(:fids)
                """
            ),
            {"tid": tenant_id, "fids": fact_ids},
        )
        return [_row_to_fact(r) for r in res.fetchall()]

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
    ) -> list[FactRecord]:
        if not allowed_scope_ids:
            return []
        now = datetime.now(UTC)
        v_target = valid_as_of or now

        # Strict authorization pre-filter + lifecycle filter + bitemporal predicate
        filters = [
            "f.tenant_id = :tid",
            "f.scope_id = ANY(:scope_ids)",
            "f.valid_from <= :v_target",
            "(f.valid_to IS NULL OR f.valid_to > :v_target)",
        ]
        params: dict[str, Any] = {
            "tid": tenant_id,
            "scope_ids": allowed_scope_ids,
            "v_target": v_target,
            "top_k": top_k,
        }

        if recorded_as_of is None:
            filters.append("f.status = 'active'")
            filters.append("f.system_to IS NULL")
        else:
            filters.append("f.status IN ('active', 'superseded')")
            filters.append("f.system_from <= :r_target")
            filters.append("(f.system_to IS NULL OR f.system_to > :r_target)")
            params["r_target"] = recorded_as_of

        if subject:
            filters.append("f.subject_key = :subj")
            params["subj"] = subject
        if predicate:
            filters.append("f.predicate = :pred")
            params["pred"] = predicate

        where_sql = " AND ".join(filters)

        if (
            mode in ("semantic", "hybrid")
            and query_embedding is not None
            and recorded_as_of is None
        ):
            params["qvec"] = _vector_literal(query_embedding)
            params["qtext"] = query_text
            sql = f"""
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata,
                       (
                           CASE WHEN fe.fact_id IS NOT NULL
                                THEN (1.0 - (fe.embedding <=> CAST(:qvec AS vector)))
                                ELSE 0.0 END
                           + CASE WHEN :qtext <> '' AND f.search_tsv @@ plainto_tsquery('english', :qtext)
                                THEN ts_rank(f.search_tsv, plainto_tsquery('english', :qtext))
                                ELSE 0.0 END
                       ) AS score
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                LEFT JOIN fact_embeddings fe ON fe.fact_id = f.fact_id
                     AND fe.tenant_id = :tid AND fe.scope_id = ANY(:scope_ids) AND fe.status = 'active'
                WHERE {where_sql}
                ORDER BY score DESC, f.source_authority DESC, f.created_at DESC
                LIMIT :top_k
            """
        else:
            score_expr = "1.0"
            if query_text:
                params["qtext"] = query_text
                params["qlike"] = f"%{query_text}%"
                filters.append(
                    "(f.canonical_text ILIKE :qlike OR f.subject_key ILIKE :qlike OR f.predicate ILIKE :qlike)"
                )
                where_sql = " AND ".join(filters)
                score_expr = "ts_rank(f.search_tsv, plainto_tsquery('english', :qtext))"
            sql = f"""
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata,
                       {score_expr} AS score
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                WHERE {where_sql}
                ORDER BY score DESC, f.source_authority DESC, f.created_at DESC
                LIMIT :top_k
            """

        res = await self._s.execute(text(sql), params)
        return [_row_to_fact(r) for r in res.fetchall()]

    async def insert_source(self, source: dict[str, Any]) -> None:
        await self._s.execute(
            text(
                """
                INSERT INTO memory_sources (
                    source_id, tenant_id, fact_id, source_system, external_source_id,
                    agent_id, reviewer_id, evidence_uri, metadata
                ) VALUES (
                    :source_id, :tenant_id, :fact_id, :source_system, :external_source_id,
                    :agent_id, :reviewer_id, :evidence_uri, CAST(:metadata AS JSONB)
                )
                """
            ),
            {**source, "metadata": json.dumps(source.get("metadata", {}))},
        )

    async def insert_lineage_edge(
        self, tenant_id: UUID, parent_fact_id: UUID, child_fact_id: UUID, relation_type: str
    ) -> None:
        await self._s.execute(
            text(
                """
                INSERT INTO memory_lineage (edge_id, tenant_id, parent_fact_id, child_fact_id, relation_type)
                VALUES (:eid, :tid, :pid, :cid, :rtype)
                ON CONFLICT DO NOTHING
                """
            ),
            {
                "eid": uuid4(),
                "tid": tenant_id,
                "pid": parent_fact_id,
                "cid": child_fact_id,
                "rtype": relation_type,
            },
        )

    async def find_seed_facts_for_quarantine(
        self, tenant_id: UUID, target_type: str, target_id: str
    ) -> list[FactRecord]:
        if target_type == "agent":
            cond = "f.created_by = :target"
            param = target_id
        elif target_type == "source":
            cond = "src.source_system = :target"
            param = target_id
        else:
            cond = "f.fact_id = CAST(:target AS UUID)"
            param = target_id

        res = await self._s.execute(
            text(
                f"""
                SELECT f.*, s.name AS scope_name,
                       src.source_system, src.external_source_id, src.agent_id AS source_agent_id,
                       src.reviewer_id, src.evidence_uri, src.metadata AS source_metadata
                FROM memory_facts f
                JOIN scopes s ON s.scope_id = f.scope_id
                LEFT JOIN memory_sources src ON src.fact_id = f.fact_id
                WHERE f.tenant_id = :tid AND {cond} AND f.status IN ('active', 'superseded', 'pending_review')
                """
            ),
            {"tid": tenant_id, "target": param},
        )
        return [_row_to_fact(r) for r in res.fetchall()]

    async def find_descendant_fact_ids(
        self, tenant_id: UUID, seed_fact_ids: list[UUID]
    ) -> list[UUID]:
        if not seed_fact_ids:
            return []
        res = await self._s.execute(
            text(
                """
                WITH RECURSIVE descendants AS (
                    SELECT child_fact_id AS fact_id, ARRAY[parent_fact_id, child_fact_id] AS path
                    FROM memory_lineage
                    WHERE tenant_id = :tid AND parent_fact_id = ANY(:seeds)
                      AND relation_type IN ('derived_from', 'corroborates')
                    UNION ALL
                    SELECT ml.child_fact_id, d.path || ml.child_fact_id
                    FROM memory_lineage ml
                    JOIN descendants d ON ml.parent_fact_id = d.fact_id
                    WHERE ml.tenant_id = :tid
                      AND ml.relation_type IN ('derived_from', 'corroborates')
                      AND NOT (ml.child_fact_id = ANY(d.path))
                )
                SELECT DISTINCT fact_id FROM descendants
                """
            ),
            {"tid": tenant_id, "seeds": seed_fact_ids},
        )
        return [row[0] for row in res.fetchall()]

    async def find_previous_version(self, tenant_id: UUID, fact_id: UUID) -> FactRecord | None:
        fact = await self.get_fact_by_id(tenant_id, fact_id)
        if not fact or not fact.supersedes_id:
            return None
        return await self.get_fact_by_id(tenant_id, fact.supersedes_id)

    async def create_quarantine_case(self, case: dict[str, Any]) -> dict[str, Any]:
        await self._s.execute(
            text(
                """
                INSERT INTO quarantine_cases (
                    case_id, tenant_id, target_type, target_id, reason, status,
                    plan_hash, impact_plan, requires_approval, requested_by
                ) VALUES (
                    :case_id, :tenant_id, :target_type, :target_id, :reason, :status,
                    :plan_hash, CAST(:impact_plan AS JSONB), :requires_approval, :requested_by
                )
                """
            ),
            {**case, "impact_plan": json.dumps(case["impact_plan"], default=str)},
        )
        return case

    async def get_quarantine_case(self, tenant_id: UUID, case_id: UUID) -> dict[str, Any] | None:
        res = await self._s.execute(
            text("SELECT * FROM quarantine_cases WHERE tenant_id = :tid AND case_id = :cid"),
            {"tid": tenant_id, "cid": case_id},
        )
        row = res.first()
        return dict(row._mapping) if row else None

    async def update_quarantine_case(
        self,
        tenant_id: UUID,
        case_id: UUID,
        *,
        status: str,
        approved_by: str | None = None,
        executed_at: datetime | None = None,
    ) -> None:
        await self._s.execute(
            text(
                """
                UPDATE quarantine_cases
                SET status = :st,
                    approved_by = COALESCE(:app, approved_by),
                    executed_at = COALESCE(:ex, executed_at)
                WHERE tenant_id = :tid AND case_id = :cid
                """
            ),
            {"st": status, "app": approved_by, "ex": executed_at, "tid": tenant_id, "cid": case_id},
        )

    async def insert_memory_event(self, event: dict[str, Any]) -> None:
        await self._s.execute(
            text(
                """
                INSERT INTO memory_events (event_id, tenant_id, fact_id, event_type, actor_id, payload)
                VALUES (:event_id, :tenant_id, :fact_id, :event_type, :actor_id, CAST(:payload AS JSONB))
                """
            ),
            {**event, "payload": json.dumps(event.get("payload", {}), default=str)},
        )

    async def insert_outbox_event(self, outbox: dict[str, Any]) -> None:
        await self._s.execute(
            text(
                """
                INSERT INTO outbox_events (
                    outbox_id, tenant_id, aggregate_type, aggregate_id,
                    event_type, payload, idempotency_key, status
                ) VALUES (
                    :outbox_id, :tenant_id, :aggregate_type, :aggregate_id,
                    :event_type, CAST(:payload AS JSONB), :idempotency_key, 'pending'
                )
                """
            ),
            {**outbox, "payload": json.dumps(outbox.get("payload", {}), default=str)},
        )

    async def claim_pending_outbox(self, limit: int = 20) -> list[dict[str, Any]]:
        res = await self._s.execute(
            text(
                """
                WITH claimed AS (
                    SELECT outbox_id FROM outbox_events
                    WHERE status IN ('pending', 'failed') AND next_retry_at <= NOW()
                    ORDER BY created_at ASC
                    LIMIT :lim
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE outbox_events o
                SET status = 'processing', attempts = o.attempts + 1
                FROM claimed
                WHERE o.outbox_id = claimed.outbox_id
                RETURNING o.*
                """
            ),
            {"lim": limit},
        )
        return [dict(r._mapping) for r in res.fetchall()]

    async def mark_outbox_processed(self, outbox_id: UUID) -> None:
        await self._s.execute(
            text(
                "UPDATE outbox_events SET status = 'processed', processed_at = NOW() WHERE outbox_id = :oid"
            ),
            {"oid": outbox_id},
        )

    async def mark_outbox_failed(
        self, outbox_id: UUID, error: str, next_retry_at: datetime, dead_letter: bool
    ) -> None:
        st = "dead_letter" if dead_letter else "failed"
        await self._s.execute(
            text(
                "UPDATE outbox_events SET status = :st, last_error = :err, next_retry_at = :nra "
                "WHERE outbox_id = :oid"
            ),
            {"st": st, "err": error[:1000], "nra": next_retry_at, "oid": outbox_id},
        )

    async def append_audit_receipt(self, receipt: dict[str, Any]) -> AuditReceiptRecord:
        prev_res = await self._s.execute(
            text(
                "SELECT record_hash FROM audit_receipts WHERE tenant_id = :tid "
                "ORDER BY seq_no DESC LIMIT 1"
            ),
            {"tid": receipt["tenant_id"]},
        )
        prev_row = prev_res.first()
        prev_hash = prev_row[0] if prev_row else "GENESIS"

        record_hash = compute_audit_hash(
            prev_hash=prev_hash,
            receipt_id=receipt["receipt_id"],
            tenant_id=receipt["tenant_id"],
            trace_id=receipt["trace_id"],
            actor_agent_id=receipt["actor_agent_id"],
            operation=receipt["operation"],
            decision=receipt["decision"],
            scope_names=receipt["scope_names"],
            fact_ids=receipt["fact_ids"],
            policy_snapshot=receipt["policy_snapshot"],
        )

        res = await self._s.execute(
            text(
                """
                INSERT INTO audit_receipts (
                    receipt_id, tenant_id, trace_id, actor_agent_id, operation, decision,
                    scope_names, fact_ids, policy_snapshot, prev_hash, record_hash
                ) VALUES (
                    :receipt_id, :tenant_id, :trace_id, :actor_agent_id, :operation, :decision,
                    CAST(:scope_names AS JSONB), CAST(:fact_ids AS JSONB), CAST(:policy_snapshot AS JSONB),
                    :prev_hash, :record_hash
                ) RETURNING seq_no, created_at
                """
            ),
            {
                **receipt,
                "scope_names": json.dumps(receipt["scope_names"]),
                "fact_ids": json.dumps(receipt["fact_ids"]),
                "policy_snapshot": json.dumps(receipt["policy_snapshot"]),
                "prev_hash": prev_hash,
                "record_hash": record_hash,
            },
        )
        inserted = res.first()
        assert inserted is not None
        return AuditReceiptRecord(
            receipt_id=receipt["receipt_id"],
            seq_no=int(inserted[0]),
            tenant_id=receipt["tenant_id"],
            trace_id=receipt["trace_id"],
            actor_agent_id=receipt["actor_agent_id"],
            operation=receipt["operation"],
            decision=receipt["decision"],
            scope_names=receipt["scope_names"],
            fact_ids=receipt["fact_ids"],
            policy_snapshot=receipt["policy_snapshot"],
            prev_hash=prev_hash,
            record_hash=record_hash,
            created_at=inserted[1],
        )

    async def query_audit_receipts(
        self,
        tenant_id: UUID,
        actor_agent_id: str | None = None,
        operation: str | None = None,
        limit: int = 50,
    ) -> list[AuditReceiptRecord]:
        filters = ["tenant_id = :tid"]
        params: dict[str, Any] = {"tid": tenant_id, "lim": limit}
        if actor_agent_id:
            filters.append("actor_agent_id = :aid")
            params["aid"] = actor_agent_id
        if operation:
            filters.append("operation = :op")
            params["op"] = operation
        res = await self._s.execute(
            text(
                f"SELECT * FROM audit_receipts WHERE {' AND '.join(filters)} ORDER BY seq_no ASC LIMIT :lim"
            ),
            params,
        )
        return [
            AuditReceiptRecord(
                receipt_id=r._mapping["receipt_id"],
                seq_no=int(r._mapping["seq_no"]),
                tenant_id=r._mapping["tenant_id"],
                trace_id=r._mapping["trace_id"],
                actor_agent_id=r._mapping["actor_agent_id"],
                operation=r._mapping["operation"],
                decision=r._mapping["decision"],
                scope_names=r._mapping["scope_names"],
                fact_ids=r._mapping["fact_ids"],
                policy_snapshot=r._mapping["policy_snapshot"],
                prev_hash=r._mapping["prev_hash"],
                record_hash=r._mapping["record_hash"],
                created_at=r._mapping["created_at"],
            )
            for r in res.fetchall()
        ]

    async def upsert_fact_embedding(
        self, fact_id: UUID, tenant_id: UUID, scope_id: UUID, status: str, embedding: list[float]
    ) -> None:
        await self._s.execute(
            text(
                """
                INSERT INTO fact_embeddings (fact_id, tenant_id, scope_id, status, embedding, updated_at)
                VALUES (:fid, :tid, :sid, :st, CAST(:vec AS vector), NOW())
                ON CONFLICT (fact_id) DO UPDATE
                SET status = EXCLUDED.status, embedding = EXCLUDED.embedding, updated_at = NOW()
                """
            ),
            {
                "fid": fact_id,
                "tid": tenant_id,
                "sid": scope_id,
                "st": status,
                "vec": _vector_literal(embedding),
            },
        )

    async def update_embedding_status(self, fact_id: UUID, status: str) -> None:
        await self._s.execute(
            text(
                "UPDATE fact_embeddings SET status = :st, updated_at = NOW() WHERE fact_id = :fid"
            ),
            {"st": status, "fid": fact_id},
        )


class PostgresStorageBackend:
    """Async SQLAlchemy + asyncpg storage backend for PostgreSQL + pgvector."""

    def __init__(self, database_url: str) -> None:
        self._engine: AsyncEngine = create_async_engine(database_url, pool_pre_ping=True)
        self._session_factory = async_sessionmaker(self._engine, expire_on_commit=False)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[PostgresStorageSession]:
        async with self._session_factory() as session, session.begin():
            yield PostgresStorageSession(session)

    @asynccontextmanager
    async def readonly(self) -> AsyncIterator[PostgresStorageSession]:
        async with self._session_factory() as session:
            yield PostgresStorageSession(session)

    async def close(self) -> None:
        await self._engine.dispose()
