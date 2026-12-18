# Phase 2: Database Schema, Models, Migrations & Seed Data

## Objective
Build the normalized, tenant-aware PostgreSQL schema with async SQLAlchemy 2.0 models, Alembic migrations, RLS scaffolding (policies created but not yet enforced on app queries), and deterministic fictional seed data.

## Prerequisites
- Phase 1 approved, including the answers to its open questions (multi-tenancy, deviations).
- Docker installed (Postgres 16 via compose and testcontainers).

## Scope
**In:** project skeleton (`pyproject.toml` with uv, ruff, mypy, pytest config), `core/config.py`, `database/` package, all ORM models, Alembic env (async), initial migrations, DB roles, seed script, constraint tests.
**Out:** any HTTP or MCP code; enabling RLS enforcement for the runtime role (Phase 7).

## Design decisions
| Decision | Rationale |
|----------|-----------|
| **SQLAlchemy 2.0 typed ORM (`Mapped[...]`, `mapped_column`), not SQLModel** | SQLModel couples API schemas to tables. We deliberately keep DTOs separate (view tiers, redaction). project.md allows SQLModel only with a clear reason, and there is none. |
| **asyncpg driver**, `async_sessionmaker(expire_on_commit=False)` | Standard async stack. `expire_on_commit=False` avoids lazy loads after commit in async code. |
| **`lazy="raise"` on relationships by default** | Forces explicit `selectinload`/`joinedload` and prevents accidental N+1 and implicit IO in async code. |
| **Postgres enums via `sa.Enum(..., name=...)`** for `employment_status`, `attendance_status`, `leave_status`, `audit_outcome` | DB-level integrity. Migrations manage enum changes explicitly. |
| **`citext` for username/email** | Case-insensitive uniqueness without `lower()` index gymnastics. |
| **Composite tenant FKs** `(org_id, x_id) → parent(org_id, id)` | Makes it impossible to link an employee to another tenant's department or manager, even through a bug. |
| **Three DB roles:** `hr_owner` (migrations, owns tables), `hr_app` (runtime: DML only, NOBYPASSRLS), `hr_readonly` (optional, reporting) | RLS is bypassed by table owners and superusers. The runtime must use a non-owner role, otherwise RLS in Phase 7 is meaningless. |
| **`audit_logs` grants:** `hr_app` gets INSERT and SELECT only | Append-only at the DB level. |
| **`updated_at` maintained by a DB trigger** | Correct even for bulk updates that bypass ORM events. |
| **Globally unique `username`/`email`** (`username` may not contain `@`, so a login string matches at most one row), plus `authn.lookup_login(login citext)`: a `SECURITY DEFINER` function in its own schema `authn`, **owned by a dedicated NOLOGIN role `hr_auth`** (not `hr_owner`). `hr_auth` has column-level `SELECT` on only `(id, org_id, username, email, password_hash, is_active, token_version)` of `users`, plus a dedicated RLS policy `users_auth_lookup FOR SELECT TO hr_auth USING (true)`. `search_path` is pinned, and `EXECUTE` is granted to `hr_app` only (ADR-11) | Login must work before the tenant is known, without giving the runtime role BYPASSRLS. *Revised during implementation:* an `hr_owner`-owned function would return zero rows once Phase 7 applies `FORCE ROW LEVEL SECURITY` (FORCE binds the owner too). A separate minimal role keeps working under FORCE and limits what the definer can read. |
| **Tenant RLS policies are created now but stay inert** (RLS is not enabled until Phase 7). They use `NULLIF(current_setting('app.org_id', true), '')::uuid`. Phase 2 tests already prove them by enabling and forcing RLS inside a rolled-back transaction | After a transaction-local `set_config` ends, a custom GUC reads back as `''`, not NULL. Without `NULLIF`, `''::uuid` would raise errors instead of failing closed. |
| **Tenant-scoped tables use explicit joins, not ORM relationships, for composite-FK links** | Overlapping `org_id` in composite FKs makes ORM relationships ambiguous. Explicit joins in repositories also keep scope filters visible for review (R-02). |
| **Immutable columns are enforced through column-level `UPDATE` grants** (`id`, `org_id` on all tenant tables; `employee_id` on leave and attendance) | Defense in depth against mass-assignment bugs: the database refuses the change. |
| **Composite FK `employees(org_id, user_id) → users(org_id, id)`** (requires `UNIQUE (org_id, id)` on users) | Prevents cross-tenant employee↔user links. |
| **One dependency resolution for both processes.** `fastapi` and `fastmcp` (→ `mcp`, `starlette`, `uvicorn`, `pydantic`) are locked together in one `uv.lock`. Resolve this **in this phase**, even though FastMCP code starts in Phase 5 | FastAPI and the MCP SDK both pin `starlette` ranges. Discovering a conflict in Phase 5 would force rework. If they can't be resolved together, split into two dependency groups/images (documented fallback). |
| **Seed via a Python script (`scripts/seed.py`), not data migrations.** Only *reference data* (roles, permissions, role_permissions, leave_types, MCP oauth client) goes in migrations | Reference data is part of the schema contract. Demo data is environment-specific. |

## Tasks
1. **Skeleton:** `pyproject.toml` (Python 3.12, deps pinned via `uv lock`), ruff/mypy/pytest config, **import-linter contracts** (layering from Phase 1 §3. Transports cannot import `domain/repositories` or `database/`, per R-02, active as soon as the packages exist), `.env.example`, `docker-compose.yml` with `postgres:16` (healthcheck) and a `db-init` SQL that creates the `hr_owner`/`hr_app` roles.
2. **`core/config.py`:** `Settings` with `DATABASE_URL` (app role), `MIGRATIONS_DATABASE_URL` (owner role), `ENVIRONMENT`, and pool sizes. `SecretStr` for passwords. A validator rejects `postgres` superuser URLs when `ENVIRONMENT != "dev"`.
3. **`database/session.py`:** engine factory, `get_session()` async generator, and a `session_scope()` context manager. Hook point `set_tenant_context(session, principal)` (a no-op until Phase 7).
4. **Models** in `database/models/`: `organization.py`, `user.py`, `rbac.py` (Role, Permission, UserRole, RolePermission), `department.py`, `employee.py`, `attendance.py`, `leave.py` (LeaveType, LeaveRequest), `token.py` (RefreshToken, OAuthClient, OAuthAuthorizationCode), `audit.py`. Use a naming convention for constraints (`ix_`, `uq_`, `fk_`, `ck_`) so Alembic autogenerate is stable.
5. **Alembic:** async `env.py` using `MIGRATIONS_DATABASE_URL` with `compare_type=True`. Migrations:
   - `0001_extensions_and_enums`: `citext`, `pgcrypto`, enum types.
   - `0002_core_tables`: all tables, constraints, indexes.
   - `0003_reference_data`: permissions, roles, role_permissions (matrix from Phase 1 §7.1), leave_types, `hr-mcp-cli` oauth client.
   - `0004_grants_and_rls_scaffold`: GRANTs to `hr_app`, `ENABLE ROW LEVEL SECURITY` and policy definitions on tenant tables (permissive policies are activated in Phase 7. `FORCE` is added then).
   - `0005_updated_at_triggers`.
   - Hand-review every autogenerated migration. Every migration must have a working `downgrade()`.
6. **Seed (`scripts/seed.py`, idempotent, `--seed 42` deterministic via Faker):**
   - Org A "Acme Fictional Corp": 10 departments, 300 employees (role `employee`), 50 HR (`employee`+`hr`), 10 admins (`employee`+`admin`). Every user has an employee record. Each employee has a manager hierarchy, 90 days of attendance, and 0–5 leave requests in mixed states.
   - Org B "Globex Fictional Ltd": 20 employees, 2 HR, 1 admin (for cross-tenant tests).
   - Known demo credentials for 3 named users per org. Usernames are globally unique: org A has `alice.employee`, `harry.hr`, `ada.admin`; org B has `gina.employee`, `gus.hr`, `greta.admin`. Passwords come from env vars `SEED_DEMO_PASSWORD`, never hard-coded. Other users get random unusable passwords.
   - Bulk insert with `insert().values([...])` in batches. Target: under 10 s.
7. **`scripts/gen_keys.py`:** generates an ES256 keypair to `./secrets/` (gitignored). Used in Phase 3, but created now so `.env.example` is complete.

## Files created
`pyproject.toml`, `uv.lock`, `.env.example`, `.gitignore`, `docker-compose.yml`, `docker/postgres/init.sql`, `core/config.py`, `database/{__init__,base,session}.py`, `database/models/*.py`, `alembic.ini`, `migrations/env.py`, `migrations/versions/0001…0005_*.py`, `scripts/seed.py`, `scripts/gen_keys.py`, `tests/conftest.py`, `tests/integration/test_schema_constraints.py`, `tests/integration/test_migrations.py`, `docs/framework-notes.md` (SQLAlchemy/asyncpg/Alembic versions).

## Tests
| Test | Asserts |
|------|---------|
| `test_migrations_roundtrip` | `upgrade head → downgrade base → upgrade head` succeeds. `alembic check` reports no drift between models and migrations. |
| `test_unique_constraints` | Duplicate username/email fails **globally**. Duplicate employee_code/department name fails within an org and succeeds across orgs. |
| `test_employee_user_same_org` | An employee in org A linked to a user in org B → FK violation. |
| `test_auth_lookup_login` | As `hr_app` with no tenant GUC: a direct `SELECT` on users returns 0 rows (after Phase 7 FORCE) while `auth_lookup_login` returns exactly one row. The function exposes no other columns. |
| `test_dependency_lock` | `uv lock --check` passes with both `fastapi` and `fastmcp` installed. `python -c "import fastapi, fastmcp"` succeeds. |
| `test_employee_single_user_link` | Two employees cannot share a `user_id`. |
| `test_cross_tenant_fk_rejected` | An employee in org A pointing at a department in org B raises an FK violation. |
| `test_check_constraints` | `end_date < start_date` and `check_out < check_in` are rejected. |
| `test_audit_append_only` | As `hr_app`, UPDATE/DELETE on `audit_logs` raises a permission error. |
| `test_reference_data` | The role→permission matrix in the DB equals the matrix constant in code (single source of truth check). |
| `test_seed_counts` | After seeding: 360 users in org A. Primary-role distribution 300 employee-only / 50 hr / 10 admin (because roles are additive, 360 users hold `employee`). Idempotent second run. |

Fixture: session-scoped `PostgresContainer("postgres:16")`. Run `init.sql` and migrations once. Each test runs in a rolled-back transaction.

## Acceptance criteria
- [ ] All tests green. `mypy --strict` and ruff clean.
- [ ] `docker compose up db && alembic upgrade head && python -m scripts.seed` works on a clean machine.
- [ ] The runtime role cannot DDL, cannot UPDATE/DELETE audit rows, and is `NOBYPASSRLS`.
- [ ] ER diagram in Phase 1 matches the actual schema (update whichever is wrong).

## Risks
- **Windows dev hosts:** testcontainers needs Docker Desktop. asyncpg works with the default Proactor loop on Python 3.12, but session-scoped async fixtures need an explicit `loop_scope="session"` in pytest-asyncio (≥0.24). Pin and record this in framework-notes.
- **Enum evolution pain:** adding a value needs `ALTER TYPE ... ADD VALUE` outside a transaction block. Document the pattern in `framework-notes.md`.
- **Seed performance:** use batch inserts and hash only the demo passwords with argon2 (others get a precomputed unusable hash).
