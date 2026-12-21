"""Audit Engine for authorized audit querying and cryptographic hash-chain verification."""

from __future__ import annotations

from uuid import UUID

from governed_memory.core.events import compute_audit_hash
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import AuditQueryRequest, AuditReceiptRecord
from governed_memory.security.authorization import AuthorizationEngine
from governed_memory.storage.interfaces import StorageBackend


class AuditEngine:
    """Queries tamper-evident audit receipts and verifies chain integrity."""

    def __init__(self, *, storage: StorageBackend, authz: AuthorizationEngine) -> None:
        self._storage = storage
        self._authz = authz

    async def query(
        self, request: AuditQueryRequest, identity: VerifiedIdentity
    ) -> list[AuditReceiptRecord]:
        async with self._storage.readonly() as session:
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            self._authz.authorize_action(
                identity=identity,
                action="memory:audit",
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
            )
            return await session.query_audit_receipts(
                identity.tenant_id,
                actor_agent_id=request.actor_agent_id,
                operation=request.operation,
                limit=request.limit,
            )

    async def verify_chain(self, tenant_id: UUID) -> tuple[bool, int]:
        """Verify every audit receipt's prev_hash and record_hash for a tenant."""
        async with self._storage.readonly() as session:
            receipts = await session.query_audit_receipts(tenant_id, limit=10000)

        expected_prev = "GENESIS"
        for rec in receipts:
            if rec.prev_hash != expected_prev:
                return False, rec.seq_no
            recomputed = compute_audit_hash(
                prev_hash=rec.prev_hash,
                receipt_id=rec.receipt_id,
                tenant_id=rec.tenant_id,
                trace_id=rec.trace_id,
                actor_agent_id=rec.actor_agent_id,
                operation=rec.operation,
                decision=rec.decision,
                scope_names=rec.scope_names,
                fact_ids=rec.fact_ids,
                policy_snapshot=rec.policy_snapshot,
            )
            if rec.record_hash != recomputed:
                return False, rec.seq_no
            expected_prev = rec.record_hash
        return True, len(receipts)
