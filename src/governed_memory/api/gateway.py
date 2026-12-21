"""Universal Gateway: trace IDs, rate limiting, and credential-to-identity resolution."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from uuid import uuid4

from governed_memory.api.service import GovernanceService
from governed_memory.core.exceptions import RateLimitExceededError
from governed_memory.core.identity import VerifiedIdentity


class SlidingWindowRateLimiter:
    """In-process per-agent sliding-window rate limiter."""

    def __init__(self, max_requests_per_minute: int = 120) -> None:
        self._limit = max_requests_per_minute
        self._windows: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        dq = self._windows[key]
        cutoff = now - 60.0
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self._limit:
            raise RateLimitExceededError(f"Rate limit exceeded ({self._limit}/min)")
        dq.append(now)


class UniversalGateway:
    """Common entry point for REST and MCP requests."""

    def __init__(self, service: GovernanceService) -> None:
        self.service = service
        self.limiter = SlidingWindowRateLimiter(service.settings.default_rate_limit_per_minute)

    async def resolve_identity(
        self,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        trace_id: str | None = None,
    ) -> VerifiedIdentity:
        tid = trace_id or str(uuid4())
        rid = str(uuid4())
        identity = await self.service.authenticate(
            api_key=api_key,
            bearer_token=bearer_token,
            trace_id=tid,
            request_id=rid,
        )
        self.limiter.check(f"{identity.tenant_id}:{identity.agent_id}")
        return identity
