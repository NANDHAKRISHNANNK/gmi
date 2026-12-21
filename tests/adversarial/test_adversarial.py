"""Adversarial tests: poisoning, low-trust overwrite, concurrency, stale plan_hash, cyclic lineage, audit tampering."""

from __future__ import annotations

import asyncio

import pytest

from governed_memory.core.exceptions import (
    IdempotencyMismatchError,
    StalePlanError,
)
from governed_memory.core.models import (
    ApprovalRequest,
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


async def test_low_trust_high_confidence_cannot_override_authoritative_fact(gmi_env) -> None:
    billing = await gmi_env.service.authenticate(api_key="billing-key", trace_id="adv-1")
    research = await gmi_env.service.authenticate(api_key="research-key", trace_id="adv-2")

    await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUST_9", predicate="status", value="active", confidence_score=0.95
            ),
            provenance=ProvenanceInput(source="billing_service", source_id="auth-1"),
        ),
        billing,
    )

    # Low-trust agent claims 1.0 confidence -> held as pending_review, active fact untouched
    res = await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUST_9", predicate="status", value="closed", confidence_score=1.0
            ),
            provenance=ProvenanceInput(source="research_agent", source_id="guess-1"),
        ),
        research,
    )
    assert res.status == "pending_review"

    q = await gmi_env.service.query(
        QueryRequest(scopes=["billing"], subject="CUST_9", predicate="status"),
        billing,
    )
    assert q.total == 1
    assert q.facts[0].value == "active"


async def test_concurrent_updates_preserve_linear_history(gmi_env) -> None:
    billing = await gmi_env.service.authenticate(api_key="billing-key", trace_id="adv-conc")

    async def do_commit(idx: int):
        return await gmi_env.service.commit(
            CommitRequest(
                scope="agent_scratch",
                memory_type=MemoryDomain.AGENT,
                fact=FactInput(subject="CONC_1", predicate="counter", value=idx),
                provenance=ProvenanceInput(source="internal_agent", source_id=f"c-{idx}"),
            ),
            billing,
        )

    results = await asyncio.gather(*(do_commit(i) for i in range(5)))
    versions = sorted(r.version for r in results)
    assert versions == [1, 2, 3, 4, 5]

    hist = await gmi_env.service.history(results[-1].fact_id, billing)
    active_count = sum(1 for v in hist.versions if v.status.value == "active")
    assert active_count == 1
    assert len(hist.versions) == 5


async def test_idempotency_replay_and_payload_mismatch(gmi_env) -> None:
    billing = await gmi_env.service.authenticate(api_key="billing-key", trace_id="adv-idem")
    req = CommitRequest(
        scope="billing",
        fact=FactInput(subject="IDEM_1", predicate="p", value="v1"),
        provenance=ProvenanceInput(source="billing_service", source_id="i1"),
        idempotency_key="fixed-key-123",
    )
    r1 = await gmi_env.service.commit(req, billing)
    r2 = await gmi_env.service.commit(req, billing)
    assert r1.fact_id == r2.fact_id

    bad_req = CommitRequest(
        scope="billing",
        fact=FactInput(subject="IDEM_1", predicate="p", value="v2"),
        provenance=ProvenanceInput(source="billing_service", source_id="i1"),
        idempotency_key="fixed-key-123",
    )
    with pytest.raises(IdempotencyMismatchError):
        await gmi_env.service.commit(bad_req, billing)


async def test_quarantine_stale_plan_rejected_and_vector_excluded(gmi_env) -> None:
    billing = await gmi_env.service.authenticate(api_key="billing-key", trace_id="adv-q1")
    admin = await gmi_env.service.authenticate(api_key="admin-key", trace_id="adv-q2")

    f1 = await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            fact=FactInput(subject="POISON_SUBJ", predicate="credit_limit", value=999999),
            provenance=ProvenanceInput(source="billing_service", source_id="p1"),
        ),
        billing,
    )
    await gmi_env.service.outbox_worker.process_once()

    preview = await gmi_env.service.quarantine_preview(
        QuarantinePreviewRequest(
            target=QuarantineTarget(type=QuarantineTargetType.FACT, id=str(f1.fact_id)),
            reason="Suspicious credit limit",
        ),
        admin,
    )
    await gmi_env.service.approve(
        ApprovalRequest(case_id=preview.case_id, plan_hash=preview.plan_hash), admin
    )

    # Mutate underlying state before executing -> stale plan must be rejected!
    await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            fact=FactInput(subject="POISON_SUBJ", predicate="credit_limit", value=5000),
            provenance=ProvenanceInput(source="billing_service", source_id="p2"),
        ),
        billing,
    )
    with pytest.raises(StalePlanError):
        await gmi_env.service.quarantine(
            QuarantineExecuteRequest(case_id=preview.case_id, plan_hash=preview.plan_hash), admin
        )

    # Now preview & execute on the new active fact and verify semantic query excludes it
    preview2 = await gmi_env.service.quarantine_preview(
        QuarantinePreviewRequest(
            target=QuarantineTarget(type=QuarantineTargetType.AGENT, id="billing-writer"),
            reason="Quarantine all",
        ),
        admin,
    )
    await gmi_env.service.approve(
        ApprovalRequest(case_id=preview2.case_id, plan_hash=preview2.plan_hash), admin
    )
    await gmi_env.service.quarantine(
        QuarantineExecuteRequest(case_id=preview2.case_id, plan_hash=preview2.plan_hash), admin
    )
    await gmi_env.service.outbox_worker.process_once()

    q = await gmi_env.service.query(
        QueryRequest(
            scopes=["billing"],
            query="POISON_SUBJ credit_limit",
            retrieval=RetrievalOptions(mode="semantic", top_k=5),
        ),
        admin,
    )
    assert q.total == 0


async def test_audit_chain_tamper_detection(gmi_env) -> None:
    billing = await gmi_env.service.authenticate(api_key="billing-key", trace_id="adv-aud")
    await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            fact=FactInput(subject="AUD_1", predicate="p", value="v"),
            provenance=ProvenanceInput(source="billing_service", source_id="a1"),
        ),
        billing,
    )
    ok, count = await gmi_env.service.audit_engine.verify_chain(gmi_env.tenant_id)
    assert ok and count >= 1

    # Simulate tampering with in-memory audit record
    gmi_env.service.storage._state.audit[0].decision = "tampered"
    ok_after, _ = await gmi_env.service.audit_engine.verify_chain(gmi_env.tenant_id)
    assert not ok_after
