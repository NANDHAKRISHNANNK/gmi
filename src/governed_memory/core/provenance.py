"""Provenance normalization, logical key hashing, and quarantine plan hashing."""

import hashlib
import json
from typing import Any
from uuid import UUID


def compute_logical_key(
    *,
    tenant_id: UUID,
    scope_id: UUID,
    memory_type: str,
    subject_key: str,
    predicate: str,
) -> str:
    """Deterministic logical key identifying a fact series within a tenant and scope."""
    raw = f"{tenant_id}|{scope_id}|{memory_type}|{subject_key.strip()}|{predicate.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_request_hash(payload: dict[str, Any]) -> str:
    """Deterministic SHA-256 hash of a request payload for idempotency checks."""
    canonical = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_plan_hash(
    *,
    tenant_id: UUID,
    target_type: str,
    target_id: str,
    fact_versions: list[tuple[str, int, str]],
    recovery_candidate_ids: list[str],
) -> str:
    """Deterministic SHA-256 hash binding a quarantine preview to exact fact versions and candidates."""
    payload = {
        "tenant_id": str(tenant_id),
        "target_type": target_type,
        "target_id": target_id,
        "fact_versions": sorted(fact_versions),
        "recovery_candidate_ids": sorted(recovery_candidate_ids),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
