"""Signed policy verification and fail-closed local policy cache."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from governed_memory.core.exceptions import PolicyExpiredError


def canonical_policy_bytes(
    tenant_id: UUID, version: int, policy_type: str, rules: dict[str, Any]
) -> bytes:
    """Produce deterministic canonical JSON bytes for HMAC/signature verification."""
    payload = {
        "tenant_id": str(tenant_id),
        "version": version,
        "policy_type": policy_type,
        "rules": rules,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_policy(
    *,
    tenant_id: UUID,
    version: int,
    policy_type: str,
    rules: dict[str, Any],
    signing_key: str,
) -> str:
    """Sign policy rules with HMAC-SHA256."""
    msg = canonical_policy_bytes(tenant_id, version, policy_type, rules)
    return hmac.new(signing_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_policy_signature(
    *,
    tenant_id: UUID,
    version: int,
    policy_type: str,
    rules: dict[str, Any],
    signature: str | None,
    signing_key: str,
) -> bool:
    """Verify policy signature; returns False if missing or invalid."""
    if not signature:
        return False
    expected = sign_policy(
        tenant_id=tenant_id,
        version=version,
        policy_type=policy_type,
        rules=rules,
        signing_key=signing_key,
    )
    return hmac.compare_digest(expected, signature)


@dataclass(slots=True)
class PolicyRecord:
    policy_id: UUID
    tenant_id: UUID
    version: int
    policy_type: str
    rules: dict[str, Any]
    signature: str | None
    issued_at: datetime
    expires_at: datetime | None
    is_active: bool = True


class LocalPolicyCache:
    """In-memory policy cache with explicit TTL and fail-closed outage semantics."""

    def __init__(
        self, *, signing_key: str, fail_closed: bool = True, ttl_seconds: int = 300
    ) -> None:
        self._signing_key = signing_key
        self._fail_closed = fail_closed
        self._ttl = timedelta(seconds=ttl_seconds)
        self._entries: dict[tuple[UUID, str], tuple[PolicyRecord, datetime]] = {}

    def put(self, policy: PolicyRecord, *, now: datetime | None = None) -> None:
        ref = now or datetime.now(UTC)
        if policy.signature is not None and not verify_policy_signature(
            tenant_id=policy.tenant_id,
            version=policy.version,
            policy_type=policy.policy_type,
            rules=policy.rules,
            signature=policy.signature,
            signing_key=self._signing_key,
        ):
            raise PolicyExpiredError(f"Invalid signature on policy {policy.policy_id}")
        self._entries[(policy.tenant_id, policy.policy_type)] = (policy, ref + self._ttl)

    def get(
        self, tenant_id: UUID, policy_type: str, *, now: datetime | None = None
    ) -> PolicyRecord | None:
        ref = now or datetime.now(UTC)
        item = self._entries.get((tenant_id, policy_type))
        if item is None:
            return None
        policy, cache_until = item
        if policy.expires_at is not None:
            exp = (
                policy.expires_at
                if policy.expires_at.tzinfo
                else policy.expires_at.replace(tzinfo=UTC)
            )
            if ref >= exp and self._fail_closed:
                raise PolicyExpiredError(
                    f"Policy {policy.policy_id} ({policy_type}) expired at {exp.isoformat()}; failing closed"
                )
        if ref >= cache_until:
            return None
        return policy

    def invalidate_tenant(self, tenant_id: UUID) -> None:
        keys = [k for k in self._entries if k[0] == tenant_id]
        for k in keys:
            del self._entries[k]
