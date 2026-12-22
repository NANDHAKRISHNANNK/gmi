# Contributing to GMI

Thanks for considering a contribution.

## Development setup

```bash
git clone https://github.com/NANDHAKRISHNANNK/governed-memory.git
cd governed-memory
uv venv
uv sync --all-extras
```

## Before opening a PR

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run pytest tests/unit tests/temporal tests/security tests/adversarial -q
```

If you touched the Docker stack, also run:

```bash
docker compose config -q
docker compose up -d --build
curl http://localhost:8000/healthz
docker compose down -v
```

If you changed the schema, update the Alembic migration and test against a live pgvector database (`GMI_TEST_DATABASE_URL`).

## Guidelines

- Keep governance server-side: clients (REST, MCP, SDK) must never bypass `GovernanceService`.
- Add tests for new behavior, especially around authorization, bitemporal filtering, and audit chains.
- Keep PRs focused and explain the problem being solved.
- Do not commit `.env`, credentials, or generated artifacts (`dist/`, `.venv/`).
- Report security issues privately per [SECURITY.md](SECURITY.md).
