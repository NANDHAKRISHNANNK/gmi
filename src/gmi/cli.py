"""Command-line entrypoint for Governed Memory Infrastructure."""

from __future__ import annotations

import sys

import uvicorn

from gmi.api.rest import create_app
from gmi.config import get_settings


def main() -> None:
    """Run database migrations (``gmi migrate``) or start the API server."""
    if len(sys.argv) > 1 and sys.argv[1] == "migrate":
        from gmi.migrations_runner import run_migrations

        run_migrations()
        return

    settings = get_settings()
    app = create_app(settings=settings)
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
