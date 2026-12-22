"""Command-line entrypoint for Governed Memory Infrastructure."""

from __future__ import annotations

import sys

import uvicorn

from governed_memory.api.rest import create_app
from governed_memory.config import get_settings


def main() -> None:
    """Run database migrations (``gmi migrate``) or start the API server."""
    if len(sys.argv) > 1 and sys.argv[1] == "migrate":
        from governed_memory.migrations_runner import run_migrations

        run_migrations()
        return

    settings = get_settings()
    app = create_app(settings=settings)
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
