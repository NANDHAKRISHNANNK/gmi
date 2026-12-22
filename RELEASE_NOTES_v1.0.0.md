# GMI v1.0.0 — Release Notes

**Release date:** 2026-12-22
**Governed Memory Infrastructure** — permissioned, bitemporal, traceable, and recoverable memory governance layer for AI agents.

## Highlights

GMI v1.0.0 is the first deployable release of the Governed Memory Infrastructure. It provides an immutable, auditable record of every operational decision made by AI agents, with deterministic logical keys, bitemporal validity, signed policy verification, provenance, audit receipts, field-level masking, and quarantine/recovery flows.

## Features

### Core memory engines
- **Commit flow (`memory.commit`)** — idempotency, authentication, trust evaluation, conflict resolution, and write engine with deterministic SHA-256 logical keys derived from `tenant|scope|domain|subject|predicate`.
- **Bitemporal versioning** — `valid_from` / `valid_to` validity windows alongside system time, version history, and supersession tracking.
- **Conflict strategies** — `supersede`, `reject`, `quarantine`, `coexist`, `authority_wins`.
- **Query flow (`memory.query`)** — authorization pre-filtering, bitemporal filtering, and per-role/scope field masking.
- **Quarantine & recovery** — preview → impact analysis → approval → compensating recovery plans.
- **Audit engine** — tamper-evident receipt chain with full provenance and lineage.

### Security & policy
- Tenant isolation and role-based authorization (`admin`, `auditor`, `writer`, `reader`).
- Hybrid identity resolution (API key + JWT) with configurable auth modes.
- HMAC-SHA256 signed policy distribution with fail-closed cache.
- Trust levels governing enterprise vs. agent memory admission.

### Interfaces
- **REST API** (FastAPI) with interactive docs at `/docs` and `/healthz` liveness endpoint.
- **MCP** server interface.
- **Python SDK** (`MemoryClient`) and `GovernanceService` public exports.
- **CLI** (`gmi`) exposed via `[project.scripts]`.
- **LangGraph / multi-agent billing examples** in `examples/`.

### Storage & workers
- **PostgreSQL + pgvector** storage backend (Alembic migration `0001_initial_schema`) and in-memory backend for tests/local use.
- **Transactional outbox worker** (`gmi.worker.outbox_worker`) with retry, backoff, and dead-letter handling for syncing canonical state to vector embeddings.
- Configurable embedding providers: `deterministic`, `sentence_transformers`, `openai_compatible`.

## Deployability

- **Docker Compose stack**: `postgres` (pgvector), one-shot `gmi-migrate` (`alembic upgrade head`), `gmi-api` (with `/healthz` healthcheck), and `gmi-worker`. Object evidence is stored on a shared local volume (`gmi_objects`); no external object-store container is required.
- `.dockerignore` to keep secrets (`.env`), virtualenvs, and local artifacts out of the build context.
- Reproducible Docker builds using `uv sync --frozen --no-dev`.
- README quickstart covering local `uv` usage, Docker Compose commands, core flows, and testing.

## Quality & CI

- **15 tests passing** across `tests/unit`, `tests/temporal`, `tests/security`, `tests/adversarial`.
- `ruff check` and `ruff format --check` clean.
- GitHub Actions workflow (`.github/workflows/ci.yml`):
  - `lint-and-test` — ruff lint, format check, pytest suite.
  - `docker-smoke` — compose config validation, image build, stack startup, `/healthz` check, teardown.
- Packaging validated with `uv build` (wheel + sdist).

## Breaking changes

None — first stable release.

## Known limitations

- Docker runtime smoke test is executed in CI; local validation requires Docker Desktop/CLI.
- Postgres integration tests require a running database and are skipped when none is available.
- Default secrets in `docker-compose.yml` (`GMI_JWT_SECRET`, `GMI_POLICY_SIGNING_KEY`) are development placeholders and **must** be overridden in production.
- Compose stack sets `GMI_EMBEDDING_PROVIDER=deterministic` for offline startup; switch to `sentence_transformers` or `openai_compatible` for production embeddings.

## Upgrade notes

First release — install with:

```bash
pip install gmi-memory
```

Or for development:

```bash
uv sync --all-extras
uv run uvicorn gmi.api.rest:create_app --factory --host 0.0.0.0 --port 8000
```

Or run the full stack:

```bash
docker compose up -d --build
curl http://localhost:8000/healthz
```
