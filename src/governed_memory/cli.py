"""Command-line entrypoint for the Governed Memory Infrastructure API server."""

from __future__ import annotations

import uvicorn

from governed_memory.api.rest import create_app
from governed_memory.config import get_settings


def main() -> None:
    """Start the GMI FastAPI server with settings from the environment."""
    settings = get_settings()
    app = create_app(settings=settings)
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
