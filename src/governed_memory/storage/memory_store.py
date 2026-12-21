"""In-memory protocol-compliant storage backend for fast unit/security/adversarial tests."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from governed_memory.core.events import compute_audit_hash
from governed_memory.core.models import (
    AuditReceiptRecord,
    FactRecord,
    FactStatus,
    MemoryDomain,
    ProvenanceRecord,
)
from governed_memory.core.temporal import matches_bitemporal
from governed_memory.storage.vector import cosine_similarity


class _InMemoryState:
    def __init__(self) -> None:
        self.tenants: dict[UUID, dict[str, Any]] = {}
        self.fleets: dict[UUID, dict[str, Any]] = {}
        self.agents: dict[str, dict[str, Any]] = {}
        self.scopes: dict[tuple[UUID, str], dict[str, Any]] = {}
        self.policies: dict[tuple[UUID, str], dict[str, Any]] = {}
        self.facts: dict[UUID, dict[str, Any]] = {}
        self.sources: dict[UUID, dict[str, Any]] = {}
        self.lineage: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.audit: list[AuditReceiptRecord] = []
        self.outbox: dict[UUID, dict[str, Any]] = {}
        self.quarantine_cases: dict[UUID, dict[str, Any]] = {}
        self.idempotency: dict[tuple[UUID, str, str], dict[str, Any]] = {}
        self.embeddings: dict[UUID, dict[str, Any]] = {}
        self.audit_seq: int = 0


class InMemoryStorageSession:
    """In-memory session mirroring PostgresStorageSession semantics."""

    def __init__(self, state: _InMemoryState) -> None:
        self._db = state

    def _to_fact_record(self, row: dict[str, Any], score: float | None = None) -> FactRecord:
        scope_name = ""
        for sc in self._db.scopes.values():
            if sc["scope_id"] == row["scope_id"]:
                scope_name = sc["name"]
                break
        src = self._db.sources.get(row["fact_id"])
        prov = (
            ProvenanceRecord(
                source=src["source_system"],
                source_id=src["external_source_id"],
                agent_id=src["agent_id"],
                reviewer_id=src.get("reviewer_id"),
                evidence_uri=src.get("evidence_uri"),
                metadata=dict(src.get("metadata", {})),
            )
            if src
            else None
        )
        return FactRecord(
            fact_id=row["fact_id"],
            tenant_id=row["tenant_id"],
            scope_id=row["scope_id"],
            scope_name=scope_name,
            memory_type=MemoryDomain(row["memory_type"]),
            subject=row["subject_key"],
            predicate=row["predicate"],
            value=deepcopy(row["object_value"]),
            canonical_text=row["canonical_text"],
            status=FactStatus(row["status"]),
            confidence_score=row.get("confidence_score"),
            source_authority=int(row["source_authority"]),
            valid_from=row["valid_from"],
            valid_to=row.get("valid_to"),
            system_from=row["system_from"],
            system_to=row.get("system_to"),
            version=int(row["version"]),
            supersedes_id=row.get("supersedes_id"),
            recovered_from_id=row.get("recovered_from_id"),
            created_by=row["created_by"],
            created_at=row["created_at"],
            score=score,
            provenance=prov,
        )

    async def get_tenant(self, tenant_id: UUID) -> dict[str, Any] | None:
        return self._db.tenants.get(tenant_id)

    async def create_tenant(
        self, tenant_id: UUID, name: str, status: str = "active"
    ) -> dict[str, Any]:
        rec = {
            "tenant_id": tenant_id,
            "name": name,
            "status": status,
            "created_at": datetime.now(UTC),
        }
        self._db.tenants[tenant_id] = rec
        return rec

    async def create_fleet(
        self, fleet_id: UUID, tenant_id: UUID, name: str, environment: str = "production"
    ) -> dict[str, Any]:
        rec = {
            "fleet_id": fleet_id,
            "tenant_id": tenant_id,
            "name": name,
            "environment": environment,
        }
        self._db.fleets[fleet_id] = rec
        return rec

    async def get_agent_by_id(self, agent_id: str) -> dict[str, Any] | None:
        return self._db.agents.get(agent_id)

    async def get_agent_by_credential_hash(self, credential_hash: str) -> dict[str, Any] | None:
        for ag in self._db.agents.values():
            if ag["credential_hash"] == credential_hash:
                return ag
        return None

    async def register_agent(self, agent: dict[str, Any]) -> dict[str, Any]:
        self._db.agents[agent["agent_id"]] = deepcopy(agent)
        return agent

    async def update_agent_status(self, tenant_id: UUID, agent_id: str, status: str) -> None:
        ag = self._db.agents.get(agent_id)
        if ag and ag["tenant_id"] == tenant_id:
            ag["status"] = status

    async def get_scope(self, tenant_id: UUID, name: str) -> dict[str, Any] | None:
        return self._db.scopes.get((tenant_id, name))

    async def get_scopes_map(self, tenant_id: UUID) -> dict[str, dict[str, Any]]:
        return {name: sc for (tid, name), sc in self._db.scopes.items() if tid == tenant_id}

    async def create_scope(self, scope: dict[str, Any]) -> dict[str, Any]:
        self._db.scopes[(scope["tenant_id"], scope["name"])] = deepcopy(scope)
        return scope

    async def get_active_policy(self, tenant_id: UUID, policy_type: str) -> dict[str, Any] | None:
        return self._db.policies.get((tenant_id, policy_type))

    async def upsert_policy(self, policy: dict[str, Any]) -> dict[str, Any]:
        self._db.policies[(policy["tenant_id"], policy["policy_type"])] = deepcopy(policy)
        return policy

    async def acquire_logical_key_lock(self, tenant_id: UUID, logical_key: str) -> None:
        return None

    async def get_idempotency(
        self, tenant_id: UUID, agent_id: str, key: str
    ) -> dict[str, Any] | None:
        return self._db.idempotency.get((tenant_id, agent_id, key))

    async def save_idempotency(
        self,
        tenant_id: UUID,
        agent_id: str,
        key: str,
        request_hash: str,
        response_payload: dict[str, Any],
    ) -> None:
        self._db.idempotency.setdefault(
            (tenant_id, agent_id, key),
            {"request_hash": request_hash, "response_payload": deepcopy(response_payload)},
        )

    async def find_active_facts_for_key(
        self, tenant_id: UUID, logical_key: str
    ) -> list[FactRecord]:
        return [
            self._to_fact_record(r)
            for r in self._db.facts.values()
            if r["tenant_id"] == tenant_id
            and r["logical_key"] == logical_key
            and r["status"] == FactStatus.ACTIVE.value
            and r["system_to"] is None
        ]

    async def get_max_version(self, tenant_id: UUID, logical_key: str) -> int:
        versions = [
            int(r["version"])
            for r in self._db.facts.values()
            if r["tenant_id"] == tenant_id and r["logical_key"] == logical_key
        ]
        return max(versions, default=0)

    async def insert_fact(self, fact: dict[str, Any]) -> FactRecord:
        row = deepcopy(fact)
        row.setdefault("created_at", datetime.now(UTC))
        self._db.facts[row["fact_id"]] = row
        return self._to_fact_record(row)

    async def close_system_version(
        self,
        tenant_id: UUID,
        fact_id: UUID,
        system_to: datetime,
        new_status: FactStatus,
        valid_to: datetime | None = None,
    ) -> None:
        row = self._db.facts.get(fact_id)
        if row and row["tenant_id"] == tenant_id:
            row["system_to"] = system_to
            row["status"] = new_status.value
            if valid_to is not None:
                row["valid_to"] = valid_to

    async def update_fact_status(
        self, tenant_id: UUID, fact_id: UUID, new_status: FactStatus
    ) -> None:
        row = self._db.facts.get(fact_id)
        if row and row["tenant_id"] == tenant_id:
            row["status"] = new_status.value

    async def get_fact_by_id(self, tenant_id: UUID, fact_id: UUID) -> FactRecord | None:
        row = self._db.facts.get(fact_id)
        if not row or row["tenant_id"] != tenant_id:
            return None
        return self._to_fact_record(row)

    async def get_fact_history(self, tenant_id: UUID, logical_key: str) -> list[FactRecord]:
        rows = [
            r
            for r in self._db.facts.values()
            if r["tenant_id"] == tenant_id and r["logical_key"] == logical_key
        ]
        rows.sort(key=lambda r: r["version"])
        return [self._to_fact_record(r) for r in rows]

    async def get_facts_by_ids(self, tenant_id: UUID, fact_ids: list[UUID]) -> list[FactRecord]:
        return [
            self._to_fact_record(self._db.facts[fid])
            for fid in fact_ids
            if fid in self._db.facts and self._db.facts[fid]["tenant_id"] == tenant_id
        ]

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
        scope_set = set(allowed_scope_ids)
        now = datetime.now(UTC)
        results: list[FactRecord] = []

        for r in self._db.facts.values():
            if r["tenant_id"] != tenant_id or r["scope_id"] not in scope_set:
                continue
            if recorded_as_of is None:
                if r["status"] != FactStatus.ACTIVE.value:
                    continue
            else:
                if r["status"] not in (FactStatus.ACTIVE.value, FactStatus.SUPERSEDED.value):
                    continue
            if not matches_bitemporal(
                valid_from=r["valid_from"],
                valid_to=r.get("valid_to"),
                system_from=r["system_from"],
                system_to=r.get("system_to"),
                valid_as_of=valid_as_of,
                recorded_as_of=recorded_as_of,
                now=now,
            ):
                continue
            if subject and r["subject_key"] != subject:
                continue
            if predicate and r["predicate"] != predicate:
                continue

            kw_score = 0.0
            if query_text:
                hay = f"{r['subject_key']} {r['predicate']} {r['canonical_text']}".lower()
                terms = [t for t in query_text.lower().split() if t]
                matches = sum(1 for t in terms if t in hay)
                kw_score = matches / max(len(terms), 1)
                if mode == "keyword" and matches == 0:
                    continue

            vec_score = 0.0
            if mode in ("semantic", "hybrid") and query_embedding is not None:
                emb = self._db.embeddings.get(r["fact_id"])
                if (
                    emb
                    and emb["tenant_id"] == tenant_id
                    and emb["scope_id"] in scope_set
                    and emb["status"] == "active"
                ):
                    vec_score = max(0.0, cosine_similarity(query_embedding, emb["embedding"]))

            score = kw_score + vec_score if query_text else 1.0
            results.append(self._to_fact_record(r, score=score))

        results.sort(key=lambda x: (x.score or 0.0, x.source_authority, x.created_at), reverse=True)
        return results[:top_k]

    async def insert_source(self, source: dict[str, Any]) -> None:
        self._db.sources[source["fact_id"]] = deepcopy(source)

    async def insert_lineage_edge(
        self, tenant_id: UUID, parent_fact_id: UUID, child_fact_id: UUID, relation_type: str
    ) -> None:
        for edge in self._db.lineage:
            if (
                edge["tenant_id"] == tenant_id
                and edge["parent_fact_id"] == parent_fact_id
                and edge["child_fact_id"] == child_fact_id
                and edge["relation_type"] == relation_type
            ):
                return
        self._db.lineage.append(
            {
                "tenant_id": tenant_id,
                "parent_fact_id": parent_fact_id,
                "child_fact_id": child_fact_id,
                "relation_type": relation_type,
            }
        )

    async def find_seed_facts_for_quarantine(
        self, tenant_id: UUID, target_type: str, target_id: str
    ) -> list[FactRecord]:
        eligible = {
            FactStatus.ACTIVE.value,
            FactStatus.SUPERSEDED.value,
            FactStatus.PENDING_REVIEW.value,
        }
        out: list[FactRecord] = []
        for r in self._db.facts.values():
            if r["tenant_id"] != tenant_id or r["status"] not in eligible:
                continue
            if target_type == "agent" and r["created_by"] == target_id:
                out.append(self._to_fact_record(r))
            elif target_type == "source":
                src = self._db.sources.get(r["fact_id"])
                if src and src["source_system"] == target_id:
                    out.append(self._to_fact_record(r))
            elif target_type == "fact" and str(r["fact_id"]) == target_id:
                out.append(self._to_fact_record(r))
        return out

    async def find_descendant_fact_ids(
        self, tenant_id: UUID, seed_fact_ids: list[UUID]
    ) -> list[UUID]:
        visited: set[UUID] = set()
        frontier = list(seed_fact_ids)
        descendants: list[UUID] = []
        while frontier:
            cur = frontier.pop(0)
            for edge in self._db.lineage:
                if (
                    edge["tenant_id"] == tenant_id
                    and edge["parent_fact_id"] == cur
                    and edge["relation_type"] in ("derived_from", "corroborates")
                ):
                    child = edge["child_fact_id"]
                    if child not in visited and child not in seed_fact_ids:
                        visited.add(child)
                        descendants.append(child)
                        frontier.append(child)
        return descendants

    async def find_previous_version(self, tenant_id: UUID, fact_id: UUID) -> FactRecord | None:
        fact = await self.get_fact_by_id(tenant_id, fact_id)
        if not fact or not fact.supersedes_id:
            return None
        return await self.get_fact_by_id(tenant_id, fact.supersedes_id)

    async def create_quarantine_case(self, case: dict[str, Any]) -> dict[str, Any]:
        c = deepcopy(case)
        self._db.quarantine_cases[c["case_id"]] = c
        return c

    async def get_quarantine_case(self, tenant_id: UUID, case_id: UUID) -> dict[str, Any] | None:
        c = self._db.quarantine_cases.get(case_id)
        if not c or c["tenant_id"] != tenant_id:
            return None
        return deepcopy(c)

    async def update_quarantine_case(
        self,
        tenant_id: UUID,
        case_id: UUID,
        *,
        status: str,
        approved_by: str | None = None,
        executed_at: datetime | None = None,
    ) -> None:
        c = self._db.quarantine_cases.get(case_id)
        if c and c["tenant_id"] == tenant_id:
            c["status"] = status
            if approved_by is not None:
                c["approved_by"] = approved_by
            if executed_at is not None:
                c["executed_at"] = executed_at

    async def insert_memory_event(self, event: dict[str, Any]) -> None:
        self._db.events.append(deepcopy(event))

    async def insert_outbox_event(self, outbox: dict[str, Any]) -> None:
        row = deepcopy(outbox)
        row.setdefault("status", "pending")
        row.setdefault("attempts", 0)
        row.setdefault("next_retry_at", datetime.now(UTC))
        row.setdefault("created_at", datetime.now(UTC))
        self._db.outbox[row["outbox_id"]] = row

    async def claim_pending_outbox(self, limit: int = 20) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        claimed: list[dict[str, Any]] = []
        for row in self._db.outbox.values():
            if row["status"] in ("pending", "failed") and row["next_retry_at"] <= now:
                row["status"] = "processing"
                row["attempts"] += 1
                claimed.append(deepcopy(row))
                if len(claimed) >= limit:
                    break
        return claimed

    async def mark_outbox_processed(self, outbox_id: UUID) -> None:
        if outbox_id in self._db.outbox:
            self._db.outbox[outbox_id]["status"] = "processed"
            self._db.outbox[outbox_id]["processed_at"] = datetime.now(UTC)

    async def mark_outbox_failed(
        self, outbox_id: UUID, error: str, next_retry_at: datetime, dead_letter: bool
    ) -> None:
        if outbox_id in self._db.outbox:
            row = self._db.outbox[outbox_id]
            row["status"] = "dead_letter" if dead_letter else "failed"
            row["last_error"] = error[:1000]
            row["next_retry_at"] = next_retry_at

    async def append_audit_receipt(self, receipt: dict[str, Any]) -> AuditReceiptRecord:
        tenant_recs = [r for r in self._db.audit if r.tenant_id == receipt["tenant_id"]]
        prev_hash = tenant_recs[-1].record_hash if tenant_recs else "GENESIS"
        self._db.audit_seq += 1
        rec_hash = compute_audit_hash(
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
        rec = AuditReceiptRecord(
            receipt_id=receipt["receipt_id"],
            seq_no=self._db.audit_seq,
            tenant_id=receipt["tenant_id"],
            trace_id=receipt["trace_id"],
            actor_agent_id=receipt["actor_agent_id"],
            operation=receipt["operation"],
            decision=receipt["decision"],
            scope_names=list(receipt["scope_names"]),
            fact_ids=list(receipt["fact_ids"]),
            policy_snapshot=dict(receipt["policy_snapshot"]),
            prev_hash=prev_hash,
            record_hash=rec_hash,
            created_at=datetime.now(UTC),
        )
        self._db.audit.append(rec)
        return rec

    async def query_audit_receipts(
        self,
        tenant_id: UUID,
        actor_agent_id: str | None = None,
        operation: str | None = None,
        limit: int = 50,
    ) -> list[AuditReceiptRecord]:
        out = [r for r in self._db.audit if r.tenant_id == tenant_id]
        if actor_agent_id:
            out = [r for r in out if r.actor_agent_id == actor_agent_id]
        if operation:
            out = [r for r in out if r.operation == operation]
        return out[:limit]

    async def upsert_fact_embedding(
        self, fact_id: UUID, tenant_id: UUID, scope_id: UUID, status: str, embedding: list[float]
    ) -> None:
        self._db.embeddings[fact_id] = {
            "fact_id": fact_id,
            "tenant_id": tenant_id,
            "scope_id": scope_id,
            "status": status,
            "embedding": list(embedding),
        }

    async def update_embedding_status(self, fact_id: UUID, status: str) -> None:
        if fact_id in self._db.embeddings:
            self._db.embeddings[fact_id]["status"] = status


class InMemoryStorageBackend:
    """Async-locked in-memory storage backend with rollback snapshot support."""

    def __init__(self) -> None:
        self._state = _InMemoryState()
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[InMemoryStorageSession]:
        async with self._lock:
            snapshot = deepcopy(self._state)
            try:
                yield InMemoryStorageSession(self._state)
            except Exception:
                self._state = snapshot
                raise

    @asynccontextmanager
    async def readonly(self) -> AsyncIterator[InMemoryStorageSession]:
        yield InMemoryStorageSession(self._state)

    async def close(self) -> None:
        return None
