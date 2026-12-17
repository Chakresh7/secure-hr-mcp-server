# Framework Notes (verified versions & APIs)

Every framework API used by the project is recorded here with the version it was verified against (ADR-10). Update this file in the phase that starts using a new API.

## Locked versions (uv.lock, 2026-12-18)

| Package | Version | Used from |
|---------|---------|-----------|
| Python | 3.12.10 | Phase 2 |
| fastapi | 0.168.2 | Phase 3 |
| **fastmcp** | **4.2.10** | Phase 5 (Gate G5) |
| mcp (SDK) | 2.3.0 | Phase 5 |
| starlette | 1.10.0 | (shared by FastAPI and FastMCP; co-resolution verified in Phase 2) |
| pydantic / pydantic-settings | 2.14.4 / 2.16.4 | Phase 2 |
| sqlalchemy | 2.1.10 | Phase 2 |
| asyncpg | 0.32.0 | Phase 2 |
| alembic | 1.20.1 | Phase 2 |
| pyjwt[crypto] / cryptography | 2.15.1 / 51.0.1 | Phase 3 (keygen in Phase 2) |
| argon2-cffi | 25.1.0 | Phase 2 (seed), Phase 3 |
| pytest / pytest-asyncio | 9.2.0 / 1.5.0 | Phase 2 |
| testcontainers | 4.15.0 | Phase 2 |
| PostgreSQL (image) | 16-alpine | Phase 2 |

## Phase 2 findings

- **FastMCP major version is 4.x**, newer than the 2.x/3.x API names assumed in the Phase 5 plan (`JWTVerifier`, `RemoteAuthProvider`, `require_scopes`, `get_access_token`, middleware hooks). **None of these are verified yet.** Gate G5 must check every one of them against 4.2.10, and the Phase 5 plan must be revised if they differ. See risk register R-04.
- **SQLAlchemy 2.1:** `Model.__table__` is typed as `FromClause`. Pass mapped classes to `insert()` for strict typing. `sqlalchemy.dialects.postgresql.CITEXT` exists natively.
- **testcontainers 4.15:** `testcontainers.postgres` is deprecated. Use `testcontainers.community.postgres.PostgresContainer(..., driver="asyncpg")`. Readiness is checked with an exec wait strategy, so no psycopg2 is needed.
- **pytest-asyncio 1.5:** session-scoped async fixtures need `asyncio_default_fixture_loop_scope = "session"` (set in pyproject). Alembic's `env.py` calls `asyncio.run()`, so tests run Alembic in a separate thread (`tests/support/db.py::run_alembic`) to avoid sharing the pytest loop.
- **PostgreSQL behaviour relied on:**
  - `FORCE ROW LEVEL SECURITY` binds the table owner, so the login-lookup `SECURITY DEFINER` function is owned by the dedicated `hr_auth` role with its own `SELECT` policy (verified by test).
  - After a transaction-local `set_config` ends, a custom GUC reads as `''`, not NULL, so policies use `NULLIF(current_setting('app.org_id', true), '')::uuid` (verified by test).
  - `SET ROLE` permission is checked against the *session* user. Role-assumption tests must log in as `hr_app`, not `SET LOCAL ROLE` from a superuser session.
  - RLS `WITH CHECK` violations raise SQLSTATE `42501`.
  - `citext` is a trusted extension, so the database owner can create it without superuser.
- **Windows dev host:** Docker Desktop must be running for the integration tests (they error rather than skip when Docker is unavailable).
