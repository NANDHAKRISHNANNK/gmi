"""Command-line entrypoint for Governed Memory Infrastructure."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

import uvicorn

from gmi import __version__
from gmi.api.rest import create_app
from gmi.config import get_settings


def build_parser() -> argparse.ArgumentParser:
    """Build the ``gmi`` command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="gmi",
        description=(
            "GMI — Governed Memory Infrastructure. "
            "Run the REST API server or apply database migrations."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    serve = subparsers.add_parser(
        "serve",
        help="Start the REST API server (default when no command is given).",
    )
    serve.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0).")
    serve.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    subparsers.add_parser(
        "migrate",
        help="Apply bundled Alembic migrations to GMI_DATABASE_URL.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Run database migrations (``gmi migrate``) or start the API server."""
    args = build_parser().parse_args(argv)

    if args.command == "migrate":
        from gmi.migrations_runner import run_migrations

        run_migrations()
        return

    host = getattr(args, "host", "0.0.0.0")
    port = getattr(args, "port", 8000)
    settings = get_settings()
    app = create_app(settings=settings)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
