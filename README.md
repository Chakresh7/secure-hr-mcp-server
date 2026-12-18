# Secure Enterprise HR MCP Server

FastAPI (authorization server + admin API) and FastMCP (OAuth resource server) over PostgreSQL, with RBAC, record-level authorization and row-level security.

> **Status: Phase 9 of 10 complete** (database; authentication; RBAC; OAuth 2.1 authorization server; MCP server with 18 tools, 5 resources and 3 prompts; record-level authorization with forced PostgreSQL row-level security; audit trail and security hardening). The full README, with architecture diagrams, auth flows and role scenarios, is delivered in Phase 10. See [docs/implementation-plan/](docs/implementation-plan/README.md) for the plan and [docs/phase-reports/](docs/phase-reports/) for progress.

## Quick start

Requires Python 3.12, [uv](https://docs.astral.sh/uv/) and Docker.

```bash
uv sync
cp .env.example .env          # then replace every password
docker compose up -d --wait db
uv run alembic upgrade head   # runs as the schema owner (MIGRATIONS_DATABASE_URL)
uv run python -m scripts.seed # fictional data: Acme (360 users), Globex (23 users)
uv run python -m scripts.gen_keys   # ES256 signing keys into ./secrets
uv run uvicorn app.main:create_app --factory --port 8000   # authorization server + API
uv run python -m mcp_server                                # MCP server on :8001
```

Or the full stack in Docker (the MCP container holds no signing key):

```bash
uv run python -m scripts.gen_keys          # ./secrets/jwt_private.pem (git-ignored)
docker compose up -d --wait                # db, migrate, api, mcp
docker compose --profile demo run --rm seed
```

Connect with the CLI client (OAuth 2.1 + PKCE, browser sign-in on a loopback redirect):

```bash
uv run python -m mcp_client.client login [--scope "employee:read leave:read"]
uv run python -m mcp_client.client whoami
uv run python -m mcp_client.client tools
uv run python -m mcp_client.client logout
```

Try it:

```bash
curl -s -X POST localhost:8000/api/v1/auth/login -H 'content-type: application/json' \
     -d '{"username":"alice.employee","password":"<SEED_DEMO_PASSWORD>"}'
curl -s localhost:8000/api/v1/auth/me -H "Authorization: Bearer <access_token>"
```

Bootstrap an additional admin (the password comes from `CREATE_ADMIN_PASSWORD` or a prompt):
`uv run python -m scripts.create_admin --org acme --username root.admin --email root.admin@acme.example`

## API (Phases 3–4, 9)

| Method | Path | Auth |
|--------|------|------|
| POST | `/api/v1/auth/login` | public, rate-limited |
| POST | `/api/v1/auth/refresh` | refresh token (rotated, reuse-detected) |
| POST | `/api/v1/auth/logout`, `/logout-all`, `/change-password` | bearer |
| GET | `/api/v1/auth/me` | bearer |
| POST/GET/PATCH | `/api/v1/admin/users[/{id}[/disable]]` | `user:manage`, own organization only |
| GET | `/api/v1/admin/roles`, `/api/v1/admin/permissions` | `rbac:read` |
| GET | `/api/v1/admin/users/{id}/permissions` | self always; others `rbac:read` |
| PUT/DELETE | `/api/v1/admin/users/{id}/roles/{role}` | `role:manage`, own organization only |
| GET | `/api/v1/admin/audit-logs` (window ≤ 31 days, ≤ 500 rows, 5/min) | `audit:read`, own organization only |
| GET | `/.well-known/jwks.json`, `/.well-known/oauth-authorization-server`, `/healthz`, `/readyz` | public |
| GET/POST | `/oauth/authorize` (PKCE S256, login + consent) | public (OAuth) |
| POST | `/oauth/token` (`authorization_code`, `refresh_token`), `/oauth/revoke` | public (OAuth) |

MCP server (`:8001/mcp`, streamable HTTP): accepts only tokens with `aud` = `MCP_RESOURCE_URI`, verified by `HrTokenVerifier`. Protected resource metadata is at `/.well-known/oauth-protected-resource/mcp`.

| Tools | Required scope (L2 gate; the service re-checks effective permissions) |
|-------|------|
| `whoami`, `get_user_permissions` | authenticated (others' permissions: `rbac:read`) |
| `get_my_profile` · `get_my_attendance` · `get_my_leaves` · `submit_leave_request` | `employee:read` · `attendance:read` · `leave:read` · `leave:create` |
| `get_employee`, `list_employees` · `create_employee` · `update_employee` · `deactivate_employee` | `employee:read_all` · `employee:create` · `employee:update` · `employee:delete` |
| `get_employee_attendance` · `get_all_leave_requests` · `approve/reject_leave_request` | `attendance:read_all` · `leave:read_all` · `leave:approve` |
| `list_departments` · `get_department_employees` · `get_audit_logs` | `department:read` · `+ employee:read_all` · `audit:read` |

Self-service tools take no employee identifier: they always act on the caller.

**Resources (Phase 8):** `hr://me/profile`, `hr://employees/{employee_id}`, `hr://departments/{department_id}` (roster only with `employee:read_all`), `hr://policies/leave` and `hr://policies/attendance` (your organization's published policy). **Prompts:** `employee_self_service`, `leave_policy_assistant(question)` (needs `leave:read`), `hr_assistant(task, details?)` (HR/admin). Prompts carry no authority: they start with a fixed preamble, and any human-written text is placed in escaped, delimited data blocks.

**Record-level access (Phase 7).** Every lookup is scoped by the policy engine: `SELF` (your own records) or `ORG` (your organization, with an org-wide permission). An out-of-scope record is reported as `not_found`, exactly like a missing one. Write rules also forbid editing or deactivating your own record and approving your own leave. PostgreSQL row-level security is enabled and **forced** on all tenant tables as an independent backstop: with no tenant context, even the schema owner sees no rows.

**Audit trail (Phase 9).** Every MCP tool call, resource read and prompt, every API call and every request refused at the MCP transport (missing/invalid token, foreign Origin, unknown Host, oversized body) writes one row to the append-only `audit_logs`: who, which client, action, resource, outcome (`allowed`/`denied`/`error`), reason, request ID, IP and user agent. Mutating tools first write an `attempted` row and do not run if it cannot be written. Arguments are recorded through an allow-list (IDs, enums, dates); free text, passwords and tokens never are. Admins query their organization's trail with the `get_audit_logs` tool or `GET /api/v1/admin/audit-logs` (window ≤ 31 days). Hardening details: [docs/security/hardening-checklist.md](docs/security/hardening-checklist.md), [docs/security/threat-model.md](docs/security/threat-model.md).

**Rate limits.** Login 5/min per IP+user; MCP 60 calls/min per user, mutations 10/min, audit queries 5/min.

### Known limitations
- **Risk R-01:** after a normal logout, the access token stays valid until it expires (at most 15 minutes). Logout-all, password change, disabling a user and role changes invalidate tokens immediately.
- **Risk R-03: single instance only.** Rate limits are kept in process memory, so this deployment is **not suitable for multi-replica production** (each replica would apply its own limits). Outside dev/test the services refuse to start when `WEB_CONCURRENCY` or `EXPECTED_REPLICAS` is above 1. A distributed limiter (FR-SCALE-1) is required before scaling out.
- Behind a reverse proxy, client IPs (rate-limit keys, audit) are the proxy's until a trusted-proxy list is configured (Phase 10).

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

CI (`.github/workflows/ci.yml`) runs the same checks plus `pip-audit` on the locked dependencies and `detect-secrets` against `.secrets.baseline`. Locally: `uvx pre-commit install`.

Production-like Compose runs use `docker compose -f docker-compose.yml ...`: the dev override (`docker-compose.override.yml`, loaded automatically otherwise) is the only place the database port is published. Outside dev the API needs `OAUTH_REQUEST_KEY` and `AUDIT_HMAC_KEY`; the MCP server never receives them.
