"""Deterministic Conflict & Contradiction Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

from governed_memory.core.models import ConflictStrategy, FactRecord, FactStatus
from governed_memory.core.temporal import intervals_overlap


@dataclass(slots=True)
class ConflictDecision:
    action: str  # "commit_active", "supersede_existing", "coexist", "quarantine_incoming", "reject"
    new_status: FactStatus
    supersede_fact_ids: list[UUID] = field(default_factory=list)
    reason: str = "no_conflict"


class ConflictEngine:
    """Evaluates incoming facts against overlapping active facts using deterministic policy rules."""

    def evaluate(
        self,
        *,
        incoming_value: Any,
        incoming_valid_from: datetime,
        incoming_valid_to: datetime | None,
        incoming_authority: int,
        existing_active: list[FactRecord],
        strategy: ConflictStrategy,
    ) -> ConflictDecision:
        overlapping = [
            f
            for f in existing_active
            if intervals_overlap(incoming_valid_from, incoming_valid_to, f.valid_from, f.valid_to)
        ]
        if not overlapping:
            return ConflictDecision(
                action="commit_active", new_status=FactStatus.ACTIVE, reason="no_overlap"
            )

        # Check if exact same value already exists
        contradictions = [f for f in overlapping if f.value != incoming_value]
        if not contradictions:
            if strategy == ConflictStrategy.COEXIST:
                return ConflictDecision(
                    action="coexist", new_status=FactStatus.ACTIVE, reason="identical_coexist"
                )
            return ConflictDecision(
                action="supersede_existing",
                new_status=FactStatus.ACTIVE,
                supersede_fact_ids=[f.fact_id for f in overlapping],
                reason="refresh_identical_fact",
            )

        if strategy == ConflictStrategy.COEXIST:
            return ConflictDecision(
                action="coexist", new_status=FactStatus.ACTIVE, reason="policy_coexist"
            )

        if strategy == ConflictStrategy.REJECT:
            return ConflictDecision(
                action="reject",
                new_status=FactStatus.REJECTED,
                reason="Contradicts active fact under 'reject' conflict policy",
            )

        if strategy == ConflictStrategy.QUARANTINE:
            return ConflictDecision(
                action="quarantine_incoming",
                new_status=FactStatus.QUARANTINED,
                reason="Contradicts active fact under 'quarantine' conflict policy",
            )

        if strategy == ConflictStrategy.AUTHORITY_WINS:
            max_existing_auth = max(f.source_authority for f in contradictions)
            if incoming_authority < max_existing_auth:
                return ConflictDecision(
                    action="reject",
                    new_status=FactStatus.REJECTED,
                    reason=(
                        f"Incoming source authority ({incoming_authority}) lower than existing "
                        f"authoritative fact ({max_existing_auth})"
                    ),
                )

        # Default & SUPERSEDE (or AUTHORITY_WINS when incoming >= existing)
        return ConflictDecision(
            action="supersede_existing",
            new_status=FactStatus.ACTIVE,
            supersede_fact_ids=[f.fact_id for f in contradictions],
            reason=f"Superseded {len(contradictions)} conflicting version(s)",
        )
