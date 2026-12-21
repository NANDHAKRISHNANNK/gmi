"""Object storage abstraction for evidence and larger artifacts."""

from __future__ import annotations

from pathlib import Path


class LocalObjectStore:
    """Filesystem-backed object store for local development and tests."""

    def __init__(self, base_dir: str | Path) -> None:
        self._base = Path(base_dir)
        self._base.mkdir(parents=True, exist_ok=True)

    async def put_evidence(
        self, key: str, content: bytes, content_type: str = "application/json"
    ) -> str:
        safe_key = key.lstrip("/").replace("..", "_")
        target = self._base / safe_key
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return f"local://{safe_key}"

    async def get_evidence(self, key: str) -> bytes | None:
        safe_key = key.removeprefix("local://").lstrip("/").replace("..", "_")
        target = self._base / safe_key
        if not target.exists():
            return None
        return target.read_bytes()
