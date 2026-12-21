"""Quarantine and Recovery Engine implementing Flow C (preview, approve, quarantine, compensate)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from governed_memory.core.exceptions import AuthorizationError, NotFoundError, StalePlanError
from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import (
    ApprovalRequest,
    FactStatus,
    LineageRelation,
    QuarantineCaseStatus,
    QuarantineExecuteRequest,
    QuarantinePreviewRequest,
    QuarantinePreviewResult,
    RecoveryCandidate,
    RecoveryReport,
)
from governed_memory.core.provenance import compute_logical_key, compute_plan_hash
from governed_memory.security.authorization import AuthorizationEngine
from governed_memory.storage.interfaces import StorageBackend


class RecoveryEngine:
    """Handles lineage-based quarantine impact analysis, approval, and compensating recovery."""

    def __init__(
        self,
        *,
        storage: StorageBackend,
        authz: AuthorizationEngine,
        approval_threshold: int = 1,
    ) -> None:
        self._storage = storage
        self._authz = authz
        self._approval_threshold = approval_threshold

    async def preview(
        self, request: QuarantinePreviewRequest, identity: VerifiedIdentity
    ) -> QuarantinePreviewResult:
        async with self._storage.transaction() as session:
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            self._authz.authorize_action(
                identity=identity,
                action="memory:quarantine_preview",
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
            )

            seeds = await session.find_seed_facts_for_quarantine(
                identity.tenant_id, request.target.type.value, request.target.id
            )
            seed_ids = [s.fact_id for s in seeds]
            descendant_ids = await session.find_descendant_fact_ids(identity.tenant_id, seed_ids)

            all_ids = list(dict.fromkeys(seed_ids + descendant_ids))
            affected_facts = await session.get_facts_by_ids(identity.tenant_id, all_ids)
            affected_id_set = {f.fact_id for f in affected_facts}

            # Evaluate recovery candidates for affected active facts that superseded an earlier version
            recovery_candidates: list[RecoveryCandidate] = []
            for f in affected_facts:
                if f.status != FactStatus.ACTIVE or not f.supersedes_id:
                    continue
                prev = await session.find_previous_version(identity.tenant_id, f.fact_id)
                if not prev:
                    continue
                prev_compromised = (
                    prev.fact_id in affected_id_set
                    or (
                        request.target.type.value == "agent"
                        and prev.created_by == request.target.id
                    )
                    or prev.status
                    in (FactStatus.QUARANTINED, FactStatus.REVOKED, FactStatus.REJECTED)
                )
                eligible = not prev_compromised and prev.status == FactStatus.SUPERSEDED
                reason = (
                    "Previous version verified uncompromised"
                    if eligible
                    else "Previous version also affected or invalid; requires manual review"
                )
                recovery_candidates.append(
                    RecoveryCandidate(
                        quarantined_fact_id=f.fact_id,
                        candidate_fact_id=prev.fact_id,
                        logical_key=compute_logical_key(
                            tenant_id=identity.tenant_id,
                            scope_id=prev.scope_id,
                            memory_type=prev.memory_type.value,
                            subject_key=prev.subject,
                            predicate=prev.predicate,
                        ),
                        candidate_version=prev.version,
                        candidate_created_by=prev.created_by,
                        eligible=eligible,
                        reason=reason,
                    )
                )

            affected_scopes = sorted({f.scope_name for f in affected_facts if f.scope_name})
            affected_agents = sorted({f.created_by for f in affected_facts})
            requires_approval = len(affected_facts) >= self._approval_threshold

            plan_hash = compute_plan_hash(
                tenant_id=identity.tenant_id,
                target_type=request.target.type.value,
                target_id=request.target.id,
                fact_versions=[(str(f.fact_id), f.version, f.status.value) for f in affected_facts],
                recovery_candidate_ids=[
                    str(c.candidate_fact_id) for c in recovery_candidates if c.eligible
                ],
            )

            case_id = uuid4()
            impact_plan = {
                "affected_fact_ids": [str(f.fact_id) for f in affected_facts],
                "affected_scopes": affected_scopes,
                "affected_agents": affected_agents,
                "recovery_candidates": [c.model_dump(mode="json") for c in recovery_candidates],
            }
            await session.create_quarantine_case(
                {
                    "case_id": case_id,
                    "tenant_id": identity.tenant_id,
                    "target_type": request.target.type.value,
                    "target_id": request.target.id,
                    "reason": request.reason,
                    "status": QuarantineCaseStatus.PREVIEWED.value,
                    "plan_hash": plan_hash,
                    "impact_plan": impact_plan,
                    "requires_approval": requires_approval,
                    "requested_by": identity.agent_id,
                }
            )

            await session.append_audit_receipt(
                {
                    "receipt_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "trace_id": identity.trace_id,
                    "actor_agent_id": identity.agent_id,
                    "operation": "memory.quarantine_preview",
                    "decision": "allowed",
                    "scope_names": affected_scopes,
                    "fact_ids": [str(f.fact_id) for f in affected_facts],
                    "policy_snapshot": {"case_id": str(case_id), "plan_hash": plan_hash},
                }
            )

            return QuarantinePreviewResult(
                case_id=case_id,
                affected_fact_ids=[f.fact_id for f in affected_facts],
                affected_fact_count=len(affected_facts),
                affected_scopes=affected_scopes,
                affected_agents=affected_agents,
                recovery_candidates=recovery_candidates,
                requires_approval=requires_approval,
                plan_hash=plan_hash,
                status=QuarantineCaseStatus.PREVIEWED,
            )

    async def approve(self, request: ApprovalRequest, identity: VerifiedIdentity) -> dict:
        async with self._storage.transaction() as session:
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            self._authz.authorize_action(
                identity=identity,
                action="memory:approve",
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
            )
            case = await session.get_quarantine_case(identity.tenant_id, request.case_id)
            if not case:
                raise NotFoundError(f"Quarantine case {request.case_id} not found")
            if case["plan_hash"] != request.plan_hash:
                raise StalePlanError("Plan hash mismatch on approval")

            new_status = (
                QuarantineCaseStatus.APPROVED.value
                if request.approved
                else QuarantineCaseStatus.REJECTED.value
            )
            await session.update_quarantine_case(
                identity.tenant_id,
                request.case_id,
                status=new_status,
                approved_by=identity.agent_id,
            )
            await session.append_audit_receipt(
                {
                    "receipt_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "trace_id": identity.trace_id,
                    "actor_agent_id": identity.agent_id,
                    "operation": "memory.approve",
                    "decision": "allowed" if request.approved else "denied",
                    "scope_names": case["impact_plan"].get("affected_scopes", []),
                    "fact_ids": case["impact_plan"].get("affected_fact_ids", []),
                    "policy_snapshot": {
                        "case_id": str(request.case_id),
                        "approved": request.approved,
                    },
                }
            )
            return {
                "case_id": str(request.case_id),
                "status": new_status,
                "approved_by": identity.agent_id,
            }

    async def execute(
        self, request: QuarantineExecuteRequest, identity: VerifiedIdentity
    ) -> RecoveryReport:
        async with self._storage.transaction() as session:
            rbac_pol = await session.get_active_policy(identity.tenant_id, "rbac")
            self._authz.authorize_action(
                identity=identity,
                action="memory:quarantine",
                rbac_policy=rbac_pol["rules"] if rbac_pol else None,
            )

            case = await session.get_quarantine_case(identity.tenant_id, request.case_id)
            if not case:
                raise NotFoundError(f"Quarantine case {request.case_id} not found")
            if case["plan_hash"] != request.plan_hash:
                raise StalePlanError("Quarantine plan hash does not match preview")
            if case["requires_approval"] and case["status"] != QuarantineCaseStatus.APPROVED.value:
                raise AuthorizationError("Quarantine case requires approval before execution")
            if case["status"] == QuarantineCaseStatus.EXECUTED.value:
                raise StalePlanError("Quarantine case already executed")

            # Revalidate live state against plan_hash to detect state drift since preview
            planned_ids = [UUID(fid) for fid in case["impact_plan"].get("affected_fact_ids", [])]
            live_facts = await session.get_facts_by_ids(identity.tenant_id, planned_ids)
            eligible_candidates = [
                RecoveryCandidate.model_validate(c)
                for c in case["impact_plan"].get("recovery_candidates", [])
                if c.get("eligible")
            ]
            live_hash = compute_plan_hash(
                tenant_id=identity.tenant_id,
                target_type=case["target_type"],
                target_id=case["target_id"],
                fact_versions=[(str(f.fact_id), f.version, f.status.value) for f in live_facts],
                recovery_candidate_ids=[str(c.candidate_fact_id) for c in eligible_candidates],
            )
            if live_hash != case["plan_hash"]:
                await session.update_quarantine_case(
                    identity.tenant_id,
                    request.case_id,
                    status=QuarantineCaseStatus.SUPERSEDED_PLAN.value,
                )
                raise StalePlanError(
                    "Underlying memory state changed since preview; generate a new preview"
                )

            tx_now = datetime.now(UTC)
            quarantined_ids: list[UUID] = []
            recovered_ids: list[UUID] = []
            skipped_ids: list[UUID] = []
            outbox_ids: list[UUID] = []

            # 1. Non-destructively quarantine all affected facts
            for f in live_facts:
                await session.close_system_version(
                    identity.tenant_id,
                    f.fact_id,
                    system_to=tx_now,
                    new_status=FactStatus.QUARANTINED,
                )
                quarantined_ids.append(f.fact_id)
                ob_id = uuid4()
                outbox_ids.append(ob_id)
                await session.insert_outbox_event(
                    {
                        "outbox_id": ob_id,
                        "tenant_id": identity.tenant_id,
                        "aggregate_type": "memory_fact",
                        "aggregate_id": f.fact_id,
                        "event_type": "FACT_QUARANTINED",
                        "payload": {
                            "fact_id": str(f.fact_id),
                            "status": FactStatus.QUARANTINED.value,
                        },
                        "idempotency_key": f"quarantine:{request.case_id}:{f.fact_id}",
                    }
                )

            # 2. Compensating recovery transitions for eligible previous versions
            for cand in case["impact_plan"].get("recovery_candidates", []):
                rc = RecoveryCandidate.model_validate(cand)
                if not rc.eligible:
                    skipped_ids.append(rc.quarantined_fact_id)
                    continue
                prev = await session.get_fact_by_id(identity.tenant_id, rc.candidate_fact_id)
                if not prev:
                    skipped_ids.append(rc.quarantined_fact_id)
                    continue

                new_fact_id = uuid4()
                next_ver = (await session.get_max_version(identity.tenant_id, rc.logical_key)) + 1
                await session.insert_fact(
                    {
                        "fact_id": new_fact_id,
                        "logical_key": rc.logical_key,
                        "tenant_id": identity.tenant_id,
                        "scope_id": prev.scope_id,
                        "memory_type": prev.memory_type.value,
                        "subject_key": prev.subject,
                        "predicate": prev.predicate,
                        "object_value": prev.value,
                        "canonical_text": prev.canonical_text,
                        "status": FactStatus.ACTIVE.value,
                        "confidence_score": prev.confidence_score,
                        "source_authority": prev.source_authority,
                        "valid_from": prev.valid_from,
                        "valid_to": prev.valid_to,
                        "system_from": tx_now,
                        "system_to": None,
                        "version": next_ver,
                        "supersedes_id": rc.quarantined_fact_id,
                        "recovered_from_id": prev.fact_id,
                        "created_by": identity.agent_id,
                        "created_at": tx_now,
                    }
                )
                await session.insert_source(
                    {
                        "source_id": uuid4(),
                        "tenant_id": identity.tenant_id,
                        "fact_id": new_fact_id,
                        "source_system": prev.provenance.source
                        if prev.provenance
                        else "recovery_engine",
                        "external_source_id": f"recovery:{request.case_id}:{prev.fact_id}",
                        "agent_id": identity.agent_id,
                        "reviewer_id": case.get("approved_by"),
                        "evidence_uri": None,
                        "metadata": {
                            "recovered_from": str(prev.fact_id),
                            "case_id": str(request.case_id),
                        },
                    }
                )
                await session.insert_lineage_edge(
                    identity.tenant_id, prev.fact_id, new_fact_id, LineageRelation.COMPENSATES.value
                )
                recovered_ids.append(new_fact_id)

                ob_id = uuid4()
                outbox_ids.append(ob_id)
                await session.insert_outbox_event(
                    {
                        "outbox_id": ob_id,
                        "tenant_id": identity.tenant_id,
                        "aggregate_type": "memory_fact",
                        "aggregate_id": new_fact_id,
                        "event_type": "FACT_RECOVERED",
                        "payload": {
                            "fact_id": str(new_fact_id),
                            "scope_id": str(prev.scope_id),
                            "status": FactStatus.ACTIVE.value,
                            "canonical_text": prev.canonical_text,
                        },
                        "idempotency_key": f"recover:{request.case_id}:{new_fact_id}",
                    }
                )

            await session.update_quarantine_case(
                identity.tenant_id,
                request.case_id,
                status=QuarantineCaseStatus.EXECUTED.value,
                executed_at=tx_now,
            )
            await session.append_audit_receipt(
                {
                    "receipt_id": uuid4(),
                    "tenant_id": identity.tenant_id,
                    "trace_id": identity.trace_id,
                    "actor_agent_id": identity.agent_id,
                    "operation": "memory.quarantine",
                    "decision": "recovered" if recovered_ids else "quarantined",
                    "scope_names": case["impact_plan"].get("affected_scopes", []),
                    "fact_ids": [str(x) for x in quarantined_ids + recovered_ids],
                    "policy_snapshot": {
                        "case_id": str(request.case_id),
                        "plan_hash": request.plan_hash,
                    },
                }
            )

            return RecoveryReport(
                case_id=request.case_id,
                status=QuarantineCaseStatus.EXECUTED,
                quarantined_fact_ids=quarantined_ids,
                recovered_fact_ids=recovered_ids,
                skipped_recovery_fact_ids=skipped_ids,
                outbox_event_ids=outbox_ids,
            )
