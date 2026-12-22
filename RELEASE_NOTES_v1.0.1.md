# GMI v1.0.1 — Release Notes

**Release date:** 2026-12-22

Patch release adding a polished command-line interface on top of v1.0.0.

## Highlights

- **CLI flags** — `gmi --help` lists available commands, and `gmi --version` prints the installed version.
- **`gmi serve`** — explicit server command with optional `--host` (default `0.0.0.0`) and `--port` (default `8000`) flags.
- **Backwards compatible** — running `gmi` with no arguments still starts the REST API server, and `gmi migrate` is unchanged.

## Distribution

- PyPI package: **`gmi-memory`** (`pip install gmi-memory`)
- Import package and console script: **`gmi`** (`import gmi`, `gmi --help`)

## Quality

- 20 tests passing (5 new CLI unit tests covering `--help`, `--version`, default serve, custom serve host/port, and migrate).
- `ruff check` and `ruff format --check` clean.

## Upgrade

```bash
pip install --upgrade gmi-memory
gmi --version   # gmi 1.0.1
```
