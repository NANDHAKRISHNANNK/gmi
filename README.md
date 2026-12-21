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

Docker Compose (postgres + minio + gmi‑api + gmi‑worker):
```bash
docker compose up -d
```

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
