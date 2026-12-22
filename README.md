# Governed Memory Infrastructure (GMI)

> **Governed Memory Infrastructure (GMI)** — permissioned, bitemporal, traceable, and recoverable memory governance layer for AI agents.

## What it does
Provides an immutable, auditable record of every operational decision made by your AI agents. Every fact you store gets:
- A **logical key** (`tenant|scope|domain|subject|predicate`) → deterministic SHA‑256 hash
- Bitemporal validity windows (`valid_from` / `valid_to`)
- Signed policy verification (HMAC‑SHA256)
- Full provenance, lineage, and audit receipts
- Field‑level masking per role/scope
- Quarantine & recovery plans with compensation

## Quick start (local)
```bash
cd D:/GMI
uv venv .          # creates .venv
uv pip install -e .
uv run gmi         # starts the API server (or run `python -m governed_memory.api.rest:create_app` for dev)
```

Docker Compose (postgres + minio + gmi‑migrate + gmi‑api + gmi‑worker):
```bash
docker compose up -d --build                 # builds image, runs migrations, starts all services
docker compose ps                            # gmi-api should report "healthy"
curl http://localhost:8000/healthz           # -> {"status":"ok","backend":"postgres"}
docker compose logs -f gmi-api               # follow API logs
docker compose down -v                       # stop and remove volumes
```
Migrations run automatically via the one-shot `gmi-migrate` service (`alembic upgrade head`)
before `gmi-api` and `gmi-worker` start. To run them manually:
```bash
docker compose run --rm gmi-migrate
```
The compose stack uses `GMI_EMBEDDING_PROVIDER=deterministic` so it works offline without
downloading embedding models; override env vars in `docker-compose.yml` for production use.

## Core flows
1. **Commit** – `memory.commit` → idempotency → auth → trust → conflict → write engine
2. **Query** – `memory.query` → authorization pre‑filter → bitemporal filter → field masking
3. **Quarantine** – preview → impact analysis → approval → compensating recovery
4. **Audit** – tamper‑evident receipt chain

## Scopes & Policies
- Tenants, scopes (billing, agent_scratch, hr, …)
- Roles: admin, auditor, writer, reader
- Conflict strategies: supersede, reject, quarantine, coexist, authority_wins
- Trust levels drive enterprise vs agent memory admission

## API docs
Once the server is running, interactive FastAPI docs are available at:
`http://localhost:8000/docs`

## Testing
```bash
pytest tests/unit tests/temporal tests/security tests/adversarial
```
All tests currently pass (15/15).

## License
MIT (to be set when released).
