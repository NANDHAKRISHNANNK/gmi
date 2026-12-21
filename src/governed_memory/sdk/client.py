"""Thin synchronous/async Python SDK calling GMI REST API without local governance bypass."""

from __future__ import annotations

from typing import Any, Self
from uuid import UUID, uuid4

import httpx


class MemoryClient:
    """Developer-friendly thin HTTP client for Governed Memory Infrastructure."""

    def __init__(
        self,
        *,
        endpoint: str,
        api_key: str | None = None,
        bearer_token: str | None = None,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        headers: dict[str, str] = {}
        if api_key:
            headers["X-API-Key"] = api_key
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = httpx.Client(
            base_url=endpoint.rstrip("/"),
            headers=headers,
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _raise_or_json(self, resp: httpx.Response) -> Any:
        if resp.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"GMI error {resp.status_code}: {resp.text}", request=resp.request, response=resp
            )
        return resp.json()

    def commit(
        self,
        *,
        scope: str,
        fact: dict[str, Any],
        provenance: dict[str, Any],
        memory_type: str = "enterprise",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        payload = {
            "scope": scope,
            "memory_type": memory_type,
            "fact": fact,
            "provenance": provenance,
            "idempotency_key": idempotency_key or str(uuid4()),
        }
        return self._raise_or_json(self._client.post("/v1/memory/commit", json=payload))

    def query(
        self,
        *,
        scopes: list[str],
        query: str = "",
        subject: str | None = None,
        predicate: str | None = None,
        valid_as_of: str | None = None,
        recorded_as_of: str | None = None,
        mode: str = "hybrid",
        top_k: int = 10,
        include_provenance: bool = True,
    ) -> dict[str, Any]:
        payload = {
            "scopes": scopes,
            "query": query,
            "subject": subject,
            "predicate": predicate,
            "temporal": {"valid_as_of": valid_as_of, "recorded_as_of": recorded_as_of},
            "retrieval": {"mode": mode, "top_k": top_k},
            "include_provenance": include_provenance,
        }
        return self._raise_or_json(self._client.post("/v1/memory/query", json=payload))

    def get(self, fact_id: UUID | str) -> dict[str, Any]:
        return self._raise_or_json(self._client.get(f"/v1/memory/{fact_id}"))

    def history(self, fact_id: UUID | str) -> dict[str, Any]:
        return self._raise_or_json(self._client.get(f"/v1/memory/{fact_id}/history"))

    def quarantine_preview(
        self, *, target_type: str, target_id: str, reason: str
    ) -> dict[str, Any]:
        payload = {"target": {"type": target_type, "id": target_id}, "reason": reason}
        return self._raise_or_json(self._client.post("/v1/memory/quarantine/preview", json=payload))

    def approve(
        self, *, case_id: UUID | str, plan_hash: str, approved: bool = True
    ) -> dict[str, Any]:
        payload = {"case_id": str(case_id), "plan_hash": plan_hash, "approved": approved}
        return self._raise_or_json(self._client.post("/v1/memory/approve", json=payload))

    def quarantine(self, *, case_id: UUID | str, plan_hash: str) -> dict[str, Any]:
        payload = {"case_id": str(case_id), "plan_hash": plan_hash}
        return self._raise_or_json(self._client.post("/v1/memory/quarantine", json=payload))

    def audit(
        self, *, actor_agent_id: str | None = None, operation: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if actor_agent_id:
            params["actor_agent_id"] = actor_agent_id
        if operation:
            params["operation"] = operation
        return self._raise_or_json(self._client.get("/v1/audit", params=params))
