"""Embedding providers and vector similarity helpers."""

from __future__ import annotations

import asyncio
import hashlib
import math
import re

import httpx


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """Compute cosine similarity between two normalized or unnormalized vectors."""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class DeterministicHashEmbedder:
    """Zero-dependency deterministic embedder using signed token feature hashing."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    async def embed_text(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        tokens = re.findall(r"[a-z0-9_]+", text.lower())
        if not tokens:
            return vec
        features: list[str] = list(tokens)
        for tok in tokens:
            if len(tok) >= 4:
                features.extend(tok[i : i + 3] for i in range(len(tok) - 2))
        for feat in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [v / norm for v in vec]
        return vec


class SentenceTransformersEmbedder:
    """Local SentenceTransformers embedding adapter (default: all-MiniLM-L6-v2, 384-dim)."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2", dim: int = 384) -> None:
        self.model_name = model_name
        self.dim = dim
        self._model = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name)
        return self._model

    def _encode_sync(self, text: str) -> list[float]:
        model = self._get_model()
        vec = model.encode(text, normalize_embeddings=True)
        return [float(x) for x in vec.tolist()]

    async def embed_text(self, text: str) -> list[float]:
        return await asyncio.to_thread(self._encode_sync, text)


class OpenAICompatibleEmbedder:
    """HTTP embedding adapter compatible with OpenAI/vLLM/local embedding endpoints."""

    def __init__(self, *, api_url: str, api_key: str, model: str, dim: int = 1536) -> None:
        self.api_url = api_url
        self.api_key = api_key
        self.model = model
        self.dim = dim

    async def embed_text(self, text: str) -> list[float]:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                self.api_url,
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={"model": self.model, "input": text},
            )
            resp.raise_for_status()
            data = resp.json()
            return [float(x) for x in data["data"][0]["embedding"]]
