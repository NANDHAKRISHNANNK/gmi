"""End-to-End Multi-Agent Enterprise Billing Demonstration (Document 2 Section 16)."""

from __future__ import annotations

import asyncio
from uuid import uuid4

from governed_memory.api.service import GovernanceService
from governed_memory.config import Settings
from governed_memory.core.exceptions import ConflictRejectedError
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
)


async def run_demo() -> None:
    settings = Settings(storage_backend="memory")
    svc = GovernanceService.from_settings(settings)

    tenant = await svc.bootstrap_tenant("acme-corp")
    tid = tenant["tenant_id"]

    await svc.create_scope(
        tenant_id=tid,
        name="billing",
        memory_domain="enterprise",
        classification="confidential",
        default_conflict_policy="authority_wins",
        min_trust_for_active=70,
    )
    await svc.set_policy(
        tenant_id=tid,
        policy_type="masking",
        rules={
            "rules": [
                {
                    "scope": "billing",
                    "exempt_roles": ["admin", "billing_writer"],
                    "mask_fields": ["payment_method_last4"],
                }
            ]
        },
    )
    await svc.set_policy(
        tenant_id=tid,
        policy_type="rbac",
        rules={
            "roles": {
                "billing_writer": ["memory:commit", "memory:query", "memory:get", "memory:history"],
                "support_reader": ["memory:query", "memory:get"],
                "research_agent": ["memory:commit", "memory:query"],
                "admin": [
                    "memory:commit",
                    "memory:query",
                    "memory:get",
                    "memory:history",
                    "memory:quarantine_preview",
                    "memory:quarantine",
                    "memory:approve",
                    "memory:audit",
                ],
                "auditor": ["memory:query", "memory:get", "memory:history", "memory:audit"],
            }
        },
    )

    await svc.register_agent(
        tenant_id=tid,
        agent_id="billing-agent",
        name="Billing Agent",
        api_key="key-billing",
        roles=["billing_writer"],
        allowed_scopes=["billing"],
        trust_level=95,
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id="support-agent",
        name="Support Agent",
        api_key="key-support",
        roles=["support_reader"],
        allowed_scopes=["billing"],
        trust_level=60,
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id="research-agent",
        name="Research Agent",
        api_key="key-research",
        roles=["research_agent"],
        allowed_scopes=["billing"],
        trust_level=30,
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id="compromised-agent",
        name="Compromised Billing Helper",
        api_key="key-compromised",
        roles=["billing_writer"],
        allowed_scopes=["billing"],
        trust_level=85,
    )
    await svc.register_agent(
        tenant_id=tid,
        agent_id="admin-agent",
        name="Security Admin",
        api_key="key-admin",
        roles=["admin"],
        allowed_scopes=["*"],
        trust_level=100,
    )

    billing_id = await svc.authenticate(api_key="key-billing", trace_id="demo-1")
    support_id = await svc.authenticate(api_key="key-support", trace_id="demo-2")
    research_id = await svc.authenticate(api_key="key-research", trace_id="demo-3")
    compromised_id = await svc.authenticate(api_key="key-compromised", trace_id="demo-4")
    admin_id = await svc.authenticate(api_key="key-admin", trace_id="demo-5")

    # 1. Billing Agent commits authoritative fact
    c1 = await svc.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUSTOMER_101",
                predicate="billing_status",
                value={"status": "active", "payment_method_last4": "4242"},
                confidence_score=0.99,
            ),
            provenance=ProvenanceInput(source="billing_service", source_id="evt_1001"),
            idempotency_key=str(uuid4()),
        ),
        billing_id,
    )
    await svc.outbox_worker.process_once()
    print(f"[1] Billing Agent committed fact {c1.fact_id} (v{c1.version})")

    # 2. Support Agent queries with field masking
    q1 = await svc.query(
        QueryRequest(
            scopes=["billing"],
            query="CUSTOMER_101 billing_status",
            retrieval=RetrievalOptions(mode="hybrid", top_k=5),
        ),
        support_id,
    )
    print(f"[2] Support Agent retrieved {q1.total} fact(s): value={q1.facts[0].value}")
    assert q1.facts[0].value["payment_method_last4"] == "***REDACTED***"

    # 3. Research Agent attempts low-trust overwrite
    c_res = await svc.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUSTOMER_101",
                predicate="billing_status",
                value={"status": "suspended"},
                confidence_score=0.99,
            ),
            provenance=ProvenanceInput(source="research_agent", source_id="obs_99"),
        ),
        research_id,
    )
    print(f"[3] Research Agent low-trust proposal held as: {c_res.status}")
    assert c_res.status == "pending_review"

    # 4. Compromised Agent writes poisoned fact + derived fact
    poison1 = await svc.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUSTOMER_101",
                predicate="billing_status",
                value={"status": "delinquent_fraud", "payment_method_last4": "0000"},
            ),
            provenance=ProvenanceInput(source="billing_service", source_id="evt_bad_1"),
        ),
        compromised_id,
    )
    poison_derived = await svc.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.AGENT,
            fact=FactInput(
                subject="CUSTOMER_101",
                predicate="account_action",
                value={"action": "freeze_account"},
            ),
            provenance=ProvenanceInput(
                source="internal_agent",
                source_id="derived_1",
                parent_fact_ids=[poison1.fact_id],
            ),
        ),
        compromised_id,
    )
    await svc.outbox_worker.process_once()
    print(f"[4] Compromised Agent poisoned {poison1.fact_id} -> derived {poison_derived.fact_id}")

    # 5. Admin previews, approves, and executes Quarantine + Compensating Recovery
    preview = await svc.quarantine_preview(
        QuarantinePreviewRequest(
            target=QuarantineTarget(type=QuarantineTargetType.AGENT, id="compromised-agent"),
            reason="Compromised agent credentials detected",
        ),
        admin_id,
    )
    print(
        f"[5] Quarantine Preview: {preview.affected_fact_count} facts affected, "
        f"{len(preview.recovery_candidates)} recovery candidate(s)"
    )
    await svc.approve(ApprovalRequest(case_id=preview.case_id, plan_hash=preview.plan_hash), admin_id)
    report = await svc.quarantine(
        QuarantineExecuteRequest(case_id=preview.case_id, plan_hash=preview.plan_hash), admin_id
    )
    await svc.outbox_worker.process_once()
    print(
        f"[6] Quarantine Executed: quarantined={len(report.quarantined_fact_ids)}, "
        f"recovered={len(report.recovered_fact_ids)}"
    )

    # 6. Support Agent queries again -> gets restored billing_status=active
    q2 = await svc.query(
        QueryRequest(scopes=["billing"], subject="CUSTOMER_101", predicate="billing_status"),
        support_id,
    )
    print(f"[7] Post-Recovery Query: value={q2.facts[0].value}, version=v{q2.facts[0].version}")
    assert q2.facts[0].value["status"] == "active"

    # 7. Verify tamper-evident audit chain
    valid_chain, count = await svc.audit_engine.verify_chain(tid)
    receipts = await svc.audit(AuditQueryRequest(limit=50), admin_id)
    print(f"[8] Audit Chain Verified: valid={valid_chain}, receipts={count}, queried={len(receipts)}")
    assert valid_chain


if __name__ == "__main__":
    asyncio.run(run_demo())
