"""Trust Evaluation Engine: separates source authority from LLM confidence scores."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from governed_memory.core.identity import VerifiedIdentity
from governed_memory.core.models import MemoryDomain, ProvenanceInput


@dataclass(frozen=True, slots=True)
class TrustDecision:
    outcome: Literal["admit_active", "pending_review", "reject"]
    source_authority: int
    reason: str


DEFAULT_SOURCE_AUTHORITY: dict[str, int] = {
    "billing_service": 95,
    "erp_service": 95,
    "crm_service": 90,
    "human_reviewer": 90,
    "verified_enterprise_api": 85,
    "internal_agent": 40,
    "research_agent": 30,
    "external_unknown": 5,
}


class TrustEvaluationEngine:
    """Evaluates whether an incoming fact meets authority/trust requirements for its target scope."""

    def evaluate(
        self,
        *,
        identity: VerifiedIdentity,
        memory_type: MemoryDomain,
        provenance: ProvenanceInput,
        scope_min_trust: int,
        trust_policy: dict[str, Any] | None = None,
    ) -> TrustDecision:
        source_map = dict(DEFAULT_SOURCE_AUTHORITY)
        blocked_sources: set[str] = set()
        if trust_policy:
            source_map.update(trust_policy.get("source_authority", {}))
            blocked_sources.update(trust_policy.get("blocked_sources", []))

        if provenance.source in blocked_sources:
            return TrustDecision(
                outcome="reject",
                source_authority=0,
                reason=f"Source '{provenance.source}' is blocked by trust policy",
            )

        # Effective source authority combines source classification and agent trust_level
        # Confidence score is explicitly NOT used to elevate authority.
        source_auth = int(source_map.get(provenance.source, min(identity.trust_level, 25)))
        effective_trust = (
            min(source_auth, identity.trust_level)
            if memory_type == MemoryDomain.ENTERPRISE
            else identity.trust_level
        )

        if memory_type == MemoryDomain.AGENT:
            if identity.trust_level <= 0:
                return TrustDecision(
                    outcome="reject",
                    source_authority=source_auth,
                    reason="Zero-trust agent rejected",
                )
            return TrustDecision(
                outcome="admit_active", source_authority=source_auth, reason="Agent memory admitted"
            )

        # Enterprise memory requires meeting scope's min_trust_for_active
        if effective_trust >= scope_min_trust:
            return TrustDecision(
                outcome="admit_active",
                source_authority=source_auth,
                reason="Source and agent meet enterprise trust threshold",
            )

        min_review_threshold = int((trust_policy or {}).get("min_review_trust", 10))
        if effective_trust >= min_review_threshold:
            return TrustDecision(
                outcome="pending_review",
                source_authority=source_auth,
                reason=(
                    f"Effective trust ({effective_trust}) below enterprise active threshold "
                    f"({scope_min_trust}); held as pending_review"
                ),
            )

        return TrustDecision(
            outcome="reject",
            source_authority=source_auth,
            reason=f"Untrusted source/agent ({effective_trust} < {min_review_threshold}) rejected",
        )
