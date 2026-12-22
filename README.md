# GMI — Governed Memory Infrastructure

[![CI](https://github.com/NANDHAKRISHNANNK/gmi/actions/workflows/ci.yml/badge.svg)](https://github.com/NANDHAKRISHNANNK/gmi/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/gmi-memory.svg)](https://pypi.org/project/gmi-memory/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](pyproject.toml)

> **Audit-grade, bitemporal, reversible memory governance for AI agents.**

Most agent memory layers answer *"what should the agent remember?"* GMI answers the harder enterprise question: *"who wrote this fact, under which policy, when was it true, and how do we prove it — and roll it back if it's poisoned?"*

Every fact stored in GMI gets:

- A **logical key** (`tenant|scope|domain|subject|predicate`) → deterministic SHA-256 hash
- **Bitemporal history** (`valid_from`/`valid_to` plus system time) so you can query "what was true then" and "what did we believe then"
- **Signed policies** (HMAC-SHA256) with fail-closed verification
- **Provenance, lineage, and a tamper-evident audit receipt chain** (append-only DB trigger)
- **Field-level masking** by role and scope
- **Conflict resolution** (`supersede`, `reject`, `quarantine`, `coexist`, `authority_wins`)
- **Quarantine and compensating recovery** — preview impact, require approval, quarantine a poisoned source or fact, and recover cleanly

---

## Why not just vector memory?

| Requirement | Typical vector memory | GMI |
|---|---|---|
| Fast semantic recall | ✅ | ✅ (pgvector + hybrid search) |
| Remember *why* a fact exists | ⚠️ optional metadata | ✅ provenance + lineage |
| Time-travel on facts | ❌ | ✅ bitemporal queries |
| Policy-enforced access + masking | ❌ | ✅ signed RBAC/masking policies |
| Immutable audit trail | ❌ | ✅ hash-chained receipts + DB trigger |
| Revoke a poisoned memory and compensate | ❌ | ✅ quarantine → approval → recovery |
| MCP + REST + Python SDK parity | ⚠️ varies | ✅ same governance core |

---

## Quick start

### Install from PyPI

```bash
pip install gmi-memory
# or: uv add gmi-memory

gmi migrate      # applies bundled Alembic migrations to GMI_DATABASE_URL (Postgres + pgvector)
gmi              # starts the REST API on http://localhost:8000
gmi --help       # list commands (serve, migrate)
gmi --version    # print installed version
```

Optional extras:

```bash
pip install "gmi-memory[sentence-transformers]"   # local neural embeddings
pip install "gmi-memory[langgraph]"               # run the LangGraph example
```

> The PyPI distribution is `gmi-memory`; the import package and CLI are both `gmi` (`import gmi`, `gmi migrate`, `gmi`).

The default embedding provider is `deterministic` (zero-dependency, offline). No model download is required to start.

### 60-second local demo (in-memory, no DB or Docker)

```bash
uv venv && uv pip install -e .
uv run python examples/multi_agent_billing/demo_billing.py
```

The demo walks through a multi-agent billing scenario: trusted writes, untrusted agent writes, masked reads, a compromised agent poisoning memory, quarantine preview → approval → execution, and audit chain verification. It runs offline using the deterministic embedder.

### REST API

```bash
uv run gmi
# or: uv run uvicorn gmi.api.rest:create_app --factory --host 0.0.0.0 --port 8000
curl http://localhost:8000/healthz
# {"status":"ok","backend":"postgres"}
```

Interactive API docs: **http://localhost:8000/docs**

### Docker Compose (Postgres + pgvector + API + worker)

```bash
docker compose up -d --build     # builds image, runs migrations, starts all services
docker compose ps                # gmi-api should report "healthy"
curl http://localhost:8000/healthz
# {"status":"ok","backend":"postgres"}
docker compose logs -f gmi-api
docker compose down -v           # stop and remove volumes
```

Migrations run automatically via the one-shot `gmi-migrate` service (`alembic upgrade head`) before `gmi-api` and `gmi-worker` start. To run them manually:

```bash
docker compose run --rm gmi-migrate
# or locally: uv run gmi migrate  (equivalent to: uv run alembic upgrade head)
```

The compose stack uses `GMI_EMBEDDING_PROVIDER=deterministic` so it starts offline without downloading models. Override env vars in `docker-compose.yml` for production, and **replace the placeholder `GMI_JWT_SECRET` / `GMI_POLICY_SIGNING_KEY`**.

---

## Python SDK example

```python
from gmi.sdk.client import MemoryClient

with MemoryClient(endpoint="http://localhost:8000", api_key="your-agent-key") as gmi:
    gmi.commit(
        scope="billing",
        fact={"subject": "CUSTOMER_101", "predicate": "billing_status",
              "value": {"status": "active", "card_last4": "4242"}},
        provenance={"source": "billing_service", "source_id": "evt_1"},
        idempotency_key="idem-1",
    )
    result = gmi.query(scopes=["billing"], subject="CUSTOMER_101")
    history = gmi.history(result["facts"][0]["fact_id"])
    audit = gmi.audit(limit=10)
```

The SDK is a thin HTTP client — it never bypasses server-side governance.

---

## Core flows

1. **Commit** — `POST /v1/memory/commit` → idempotency → auth → trust → conflict resolution → write engine → outbox event
2. **Query** — `POST /v1/memory/query` → authorization pre-filter → bitemporal filter → hybrid retrieval → field masking
3. **Quarantine** — `preview` → impact analysis → `approve` → compensating recovery `quarantine`
4. **Audit** — `GET /v1/audit` → tamper-evident receipt chain with provenance

### MCP server

`gmi.api.mcp.create_mcp_server(service)` exposes the same eight governed tools over MCP (`memory_commit`, `memory_query`, `memory_get`, `memory_history`, `memory_quarantine_preview`, `memory_approve`, `memory_quarantine`, `memory_audit`), backed by the exact same `GovernanceService` as REST.

### Architecture

```
AI agent / MCP client / Python SDK
                │
        REST (FastAPI) · MCP · SDK
                │
    UniversalGateway (auth, identity, rate limits)
                │
    GovernanceService
     ├─ WriteEngine      (idempotency, trust, conflict, versions, outbox)
     ├─ ReadEngine       (policy filter, bitemporal, masking)
     ├─ RecoveryEngine   (quarantine preview → approval → compensation)
     └─ AuditEngine      (hash-chained receipts, provenance)
                │
 StorageBackend:  PostgreSQL + pgvector   |   in-memory (tests/demo)
 OutboxWorker:    canonical DB → embeddings sync with retry/dead-letter
```

---

## Scopes, policies & configuration

- **Tenants & scopes** (`billing`, `agent_scratch`, `hr`, …) with `agent` vs `enterprise` memory domains
- **Roles:** `admin`, `auditor`, `writer`, `reader` (customizable via RBAC policy)
- **Conflict strategies:** `supersede`, `reject`, `quarantine`, `coexist`, `authority_wins`
- **Trust levels** control whether agent-sourced facts are auto-active or need review
- **Embedding providers:** `deterministic` (default, offline), `sentence_transformers` (requires the optional extra), `openai_compatible`

All settings use the `GMI_` prefix (e.g. `GMI_DATABASE_URL`, `GMI_STORAGE_BACKEND`, `GMI_EMBEDDING_PROVIDER`, `GMI_JWT_SECRET`, `GMI_POLICY_SIGNING_KEY`).

---

## Testing

```bash
uv sync --all-extras
uv run pytest tests/unit tests/temporal tests/security tests/adversarial -q   # 15 tests
uv run ruff check src tests
uv run ruff format --check src tests
```

Postgres integration tests live in `tests/integration/` and run when `GMI_TEST_DATABASE_URL` points at a migrated pgvector database.

---

## Project status

`v1.0.1` — core engines, REST + MCP + SDK, Postgres/pgvector backend, migrations, outbox worker, Docker Compose stack, and CI (lint, tests, Docker smoke test) are in place. The PyPI distribution is `gmi-memory`; the import package and CLI are `gmi`.

Known limitations:
- Docker runtime is validated by the CI `docker-smoke` job.
- Compose secrets are development placeholders — override them in production.
- `sentence_transformers` embeddings require the optional extra and download a model on first use; the default `deterministic` provider works offline.

See [RELEASE_NOTES_v1.0.1.md](RELEASE_NOTES_v1.0.1.md) for the latest changes and [RELEASE_NOTES_v1.0.0.md](RELEASE_NOTES_v1.0.0.md) for the full feature release notes.

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)

## License

[MIT](LICENSE)
