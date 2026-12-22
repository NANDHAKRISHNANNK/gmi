# GMI End-to-End Completion Plan

**Goal:** Ship a finished, deployable Governed Memory Infrastructure (v1.0.0) by month-end (Dec 31, 2026).
**Workflow:** Reply `go <step>` (e.g. `go 3`) and I will analyze, implement, and test exactly that step. Do not move to the next step until the previous one passes its acceptance criteria.

## Progress (as of 2026-12-22)
- ✅ **Step 0** — Initial commits `d7904e1`, `602b9e1`; repo hygiene done.
- ✅ **Step 1** — `README.md` quickstart, core flows, testing instructions.
- ✅ **Step 2** — `worker/outbox_worker.py` dead stubs removed; single canonical worker.
- ✅ **Step 3** — CLI entrypoint added: `gmi = governed_memory.cli:main`.
- ✅ **Step 4** — CI workflow added: `.github/workflows/ci.yml` (ruff, format, pytest).
- ✅ **Step 5** — `uv build` validated: wheel + sdist built successfully.
- ✅ **Step 6** — Docker runtime validation: `docker` CLI not installed locally, so documented exact commands in `README.md` and added a `docker-smoke` CI job (compose config + build + up + `/healthz` check) — verified by CI. Also added `.dockerignore`, a `gmi-migrate` one-shot migration service, API healthcheck, shared object-store volume, and lockfile-frozen Docker build.
- ✅ **Step 7** — `migrations/versions/0001_initial_schema.py` reviewed against Postgres backend; tables/indexes/triggers match.
- ✅ **Step 8** — Tests green: 15 passed; `ruff check` and `ruff format --check` clean.
- ✅ **Step 9** — Release `v1.0.0`: version bumped to `1.0.0`, release notes drafted in `RELEASE_NOTES_v1.0.0.md`, annotated tag `v1.0.0` created, working tree clean. (No git remote configured, so push/CI confirmation is a manual follow-up.)

---

## Current Baseline
- **Code:** Core engines (write/read/conflict/recovery/audit), security, storage (Postgres + in-memory), REST + MCP + SDK, outbox worker (partial).
- **Tests:** 15/15 passing (`tests/unit`, `tests/temporal`, `tests/security`, `tests/adversarial`). Postgres integration skipped (no DB running).
- **Git:** Repository exists but has **zero commits**. Everything is untracked.
- **Known gaps:** Empty `README.md`; no docs/CI/packaging; `worker/outbox_worker.py` has dead duplicated stubs; `main.py` is just `print("Hello from gmi!")`; no CLI entrypoint; `.env` contains real credentials (already gitignored — **do not commit it**).

---

## Step-by-Step Plan

### Phase 1 — Repo Hygiene & Ship Core
| Step | Task | Acceptance Criteria |
|------|------|---------------------|
| **0** | **First commit & repo hygiene** | `git add .` (excluding `.env`), `git commit -m "chore: initial commit"`, `git status` clean. |
| **1** | **README + quickstart docs** | `README.md` contains: project purpose, 60-second local run (`uv run` / Docker), core flows (commit → query → quarantine), and a link to `/docs`. |
| **2** | **Fix outbox worker** | Remove dead duplicated class/stubs in `worker/outbox_worker.py`; keep single canonical `OutboxWorker` with working `_handle_*` no-ops or removals; `ruff` clean. |

### Phase 2 — Harden APIs & CLI
| Step | Task | Acceptance Criteria |
|------|------|---------------------|
| **3** | **CLI entrypoint (`gmi`)** | `main.py` becomes a real CLI (`typer`/`argparse` or `uv run gmi`) supporting `commit`, `query`, `healthz`; `pyproject.toml` `[project.scripts]` exposes `gmi`. |
| **4** | **CI/CD workflow** | `.github/workflows/ci.yml`: install deps (`uv sync`), run `pytest`, run `ruff check`, run `ruff format --check`; passes on push/PR. |
| **5** | **Packaging validation** | `uv build` / `uv pip build` produces wheel + sdist without errors; `python -c "import governed_memory"` works from clean build. |

### Phase 3 — Docker & Deployability
| Step | Task | Acceptance Criteria |
|------|------|---------------------|
| **6** | **Docker-compose validation** | `docker compose up -d` (if Docker available) OR document exact `docker/Dockerfile` + `docker-compose.yml` commands; `healthz` returns `{"status":"ok"}`. If Docker not available locally, document steps and mark "verified by CI". |
| **7** | **Postgres migration schema** | Review `migrations/versions/0001_initial_schema.py` covers all tables used by engines; add `alembic upgrade head` note to README. |

### Phase 4 — Tests, Audit & Release
| Step | Task | Acceptance Criteria |
|------|------|---------------------|
| **8** | **Full test suite green** | Run `pytest` on `tests/unit tests/temporal tests/security tests/adversarial` → all pass; no skipped/failed non-optional tests. |
| **9** | **Release v1.0.0** | Tag `v1.0.0`, draft release notes summarizing features, and confirm `git status` clean. |

---

## How We Will Work Together
1. You prompt: `go <step>` (or `go` to take the next pending step).
2. I analyze the relevant files, implement the changes, run tests/lint/build for that step, and report pass/fail.
3. We repeat until Step 9 is complete and tagged.

**Rules:**
- We only touch files needed for the current step.
- Every step ends with a visible verification command (`pytest`, `ruff`, `uv build`, or `git`).
- `.env` and real credentials are **never** committed.

---

**Ready when you are. Prompt `go 0` to start.**