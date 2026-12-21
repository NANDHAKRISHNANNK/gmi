"""Bitemporal correctness tests: valid_as_of, recorded_as_of, and late-arriving updates."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from governed_memory.core.models import (
    CommitRequest,
    FactInput,
    MemoryDomain,
    ProvenanceInput,
    QueryRequest,
    RetrievalOptions,
    TemporalFilter,
)


async def test_bitemporal_valid_time_vs_recorded_time(gmi_env) -> None:
    writer = await gmi_env.service.authenticate(api_key="billing-key", trace_id="t-bi")

    dec_01 = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
    dec_10 = datetime(2026, 12, 10, 0, 0, tzinfo=UTC)

    # Initial fact recorded at t1: billing_status = active starting Dec 1
    await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUSTOMER_301",
                predicate="billing_status",
                value={"status": "active"},
                valid_from=dec_01,
            ),
            provenance=ProvenanceInput(source="billing_service", source_id="b1"),
        ),
        writer,
    )
    await asyncio.sleep(0.02)
    t_between = datetime.now(UTC)
    await asyncio.sleep(0.02)

    # Late-arriving update recorded at t2: effective Dec 10, billing_status = inactive
    await gmi_env.service.commit(
        CommitRequest(
            scope="billing",
            memory_type=MemoryDomain.ENTERPRISE,
            fact=FactInput(
                subject="CUSTOMER_301",
                predicate="billing_status",
                value={"status": "inactive"},
                valid_from=dec_10,
            ),
            provenance=ProvenanceInput(source="billing_service", source_id="b2"),
        ),
        writer,
    )

    # What did the system know at t_between? -> active
    q_then = await gmi_env.service.query(
        QueryRequest(
            scopes=["billing"],
            subject="CUSTOMER_301",
            predicate="billing_status",
            temporal=TemporalFilter(valid_as_of=dec_10, recorded_as_of=t_between),
            retrieval=RetrievalOptions(mode="keyword"),
        ),
        writer,
    )
    assert q_then.total == 1
    assert q_then.facts[0].value["status"] == "active"

    # What is true as of Dec 15 in current system state? -> inactive
    q_now = await gmi_env.service.query(
        QueryRequest(
            scopes=["billing"],
            subject="CUSTOMER_301",
            predicate="billing_status",
            temporal=TemporalFilter(valid_as_of=dec_10 + timedelta(days=5)),
            retrieval=RetrievalOptions(mode="keyword"),
        ),
        writer,
    )
    assert q_now.total == 1
    assert q_now.facts[0].value["status"] == "inactive"
