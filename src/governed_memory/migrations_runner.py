"""Programmatic Alembic migration runner bundled with the installed package."""

from __future__ import annotations

from importlib.resources import files

from alembic import command
from alembic.config import Config


def run_migrations(revision: str = "head") -> None:
    """Apply bundled Alembic migrations up to ``revision`` against ``GMI_DATABASE_URL``."""
    package_root = files("governed_memory")
    bundled_ini = package_root.joinpath("_alembic.ini")
    bundled_migrations = package_root.joinpath("_migrations")
    if bundled_ini.is_file() and bundled_migrations.is_dir():
        config_path = str(bundled_ini)
        script_location = str(bundled_migrations)
    else:
        # Source checkout (editable install): use repository-root alembic files.
        from pathlib import Path

        root = Path.cwd()
        config_path = str(root / "alembic.ini")
        script_location = str(root / "migrations")
    config = Config(config_path)
    config.set_main_option("script_location", script_location)
    command.upgrade(config, revision)
