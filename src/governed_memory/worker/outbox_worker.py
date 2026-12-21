"""Transactional Outbox Worker synchronizing canonical PostgreSQL state to pgvector."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID

from governed_memory.config import get_settings
from governed_memory.storage.interfaces import EmbeddingProvider, StorageBackend
from governed_memory.storage.postgres import PostgresStorageBackend
from governed_memory.storage.vector import (
    DeterministicHashEmbedder,
    OpenAICompatibleEmbedder,
    SentenceTransformersEmbedder,
)

logger = logging.getLogger("governed_memory.outbox_worker")


class OutboxWorker:
    """Reliable outbox processor for memory events and compensating recovery."""

    def __init__(
        self,
        *,
        storage: StorageBackend,
        embedder: EmbeddingProvider,
        max_attempts: int = 5,
    ) -> None:
        self._storage = storage
        self._embedder = embedder
        self._max_attempts = max_attempts

    async def process_once(self, batch_size: int = 20) -> int:
        """Claim and process one batch of pending outbox events; returns count processed."""
        async with self._storage.transaction() as session:
            events = await session.claim_pending_outbox(limit=batch_size)

        processed = 0
        for ev in events:
            outbox_id = ev["outbox_id"]
            try:
                payload = ev["payload"]
                fact_id = UUID(payload["fact_id"])
                tenant_id = ev["tenant_id"]

                async with self._storage.transaction() as session:
                    canonical = await session.get_fact_by_id(tenant_id, fact_id)
                    if canonical is None:
                        await session.mark_outbox_processed(outbox_id)
                        processed += 1
                        continue

                    if (
                        ev["event_type"] in ("FACT_UPSERTED", "FACT_RECOVERED")
                        and canonical.status.value == "active"
                    ):
                        vec = await self._embedder.embed_text(canonical.canonical_text)
                        await session.upsert_fact_embedding(
                            fact_id=canonical.fact_id,
                            tenant_id=canonical.tenant_id,
                            scope_id=canonical.scope_id,
                            status=canonical.status.value,
                            embedding=vec,
                        )
                    else:
                        await session.update_embedding_status(
                            canonical.fact_id, canonical.status.value
                        )

                    await session.mark_outbox_processed(outbox_id)
                    processed += 1
            except Exception as exc:
                attempts = int(ev.get("attempts", 1))
                dead_letter = attempts >= self._max_attempts
                backoff = min(60, 2**attempts)
                next_retry = datetime.now(UTC) + timedelta(seconds=backoff)
                async with self._storage.transaction() as session:
                    await session.mark_outbox_failed(
                        outbox_id=outbox_id,
                        error=str(exc),
                        next_retry_at=next_retry,
                        dead_letter=dead_letter,
                    )
                logger.warning("Outbox event %s failed (attempt %d): %s", outbox_id, attempts, exc)
        return processed

    async def run_forever(self, poll_interval_seconds: float = 1.0) -> None:
        while True:
            count = await self.process_once()
            if count == 0:
                await asyncio.sleep(poll_interval_seconds)


async def _main() -> None:
    settings = get_settings()
    storage = PostgresStorageBackend(settings.database_url)
    embedder: EmbeddingProvider
    if (
        settings.embedding_provider == "openai_compatible"
        and settings.embedding_api_url
        and settings.embedding_api_key
    ):
        embedder = OpenAICompatibleEmbedder(
            api_url=settings.embedding_api_url,
            api_key=settings.embedding_api_key,
            model=settings.embedding_model,
            dim=settings.embedding_dim,
        )
    elif settings.embedding_provider == "sentence_transformers":
        embedder = SentenceTransformersEmbedder(
            model_name=settings.sentence_transformers_model,
            dim=settings.embedding_dim,
        )
    else:
        embedder = DeterministicHashEmbedder(dim=settings.embedding_dim)
    worker = OutboxWorker(
        storage=storage, embedder=embedder, max_attempts=settings.outbox_max_attempts
    )
    try:
        await worker.run_forever(settings.outbox_poll_interval_seconds)
    finally:
        await storage.close()


if __name__ == "__main__":
    asyncio.run(_main())
