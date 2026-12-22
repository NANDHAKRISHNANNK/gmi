"""Domain event definitions and audit hash-chain helpers."""

import hashlib
import json
from typing import Any
from uuid import UUID


def compute_audit_hash(
    *,
    prev_hash: str,
    receipt_id: UUID,
    tenant_id: UUID,
    trace_id: str,
    actor_agent_id: str,
    operation: str,
    decision: str,
    scope_names: list[str],
    fact_ids: list[str],
    policy_snapshot: dict[str, Any],
) -> str:
    """Compute SHA-256 tamper-evident hash chaining prev_hash to current audit payload."""
    body = {
        "prev_hash": prev_hash,
        "receipt_id": str(receipt_id),
        "tenant_id": str(tenant_id),
        "trace_id": trace_id,
        "actor_agent_id": actor_agent_id,
        "operation": operation,
        "decision": decision,
        "scope_names": scope_names,
        "fact_ids": fact_ids,
        "policy_snapshot": policy_snapshot,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
