# Secure Enterprise HR MCP Server

FastAPI (authorization server + admin API) and FastMCP (OAuth resource server) over PostgreSQL, with RBAC, record-level authorization and row-level security.

> **Status: Phase 2 of 10 complete** (database schema, migrations, seed). The full README, with architecture diagrams, auth flows and role scenarios, is delivered in Phase 10. See [docs/implementation-plan/](docs/implementation-plan/README.md) for the plan and [docs/phase-reports/](docs/phase-reports/) for progress.

## Quick start (database)

Requires Python 3.12, [uv](https://docs.astral.sh/uv/) and Docker.

```bash
uv sync
cp .env.example .env          # then replace every password
docker compose up -d --wait db
uv run alembic upgrade head   # runs as the schema owner (MIGRATIONS_DATABASE_URL)
uv run python -m scripts.seed # fictional data: Acme (360 users), Globex (23 users)
uv run python -m scripts.gen_keys   # ES256 signing keys into ./secrets (used from Phase 3)
```

Demo users (password = `SEED_DEMO_PASSWORD`): `alice.employee`, `harry.hr`, `ada.admin` (Acme), and `gina.employee`, `gus.hr`, `greta.admin` (Globex).

## Database roles

| Role | Purpose |
|------|---------|
| `hr_owner` | Owns the schema. Used only by migrations and the seed script. |
| `hr_app` | Runtime role for FastAPI and FastMCP: least-privilege DML, not an owner, `NOBYPASSRLS`, append-only audit log, 5 s statement timeout. |
| `hr_auth` | NOLOGIN. Owns `authn.lookup_login()`, the only cross-tenant read (login columns only). |

## Checks

```bash
uv run pytest                 # unit + integration (starts PostgreSQL 16 via testcontainers)
uv run pytest -m security     # security proofs only
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run lint-imports           # layer contracts
```
