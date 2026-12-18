# Secure Enterprise HR MCP Server: Implementation Plan

This folder breaks [project.md](../../project.md) into 10 phases. Each phase can be built and reviewed on its own. **A phase does not start until the previous one is approved.**

| # | Phase | Plan | Depends on |
|---|-------|------|-----------|
| 1 | Requirements analysis & architecture | [phase-01-architecture.md](phase-01-architecture.md) | — |
| 2 | Database schema, models, migrations, seed | [phase-02-database.md](phase-02-database.md) | 1 |
| 3 | FastAPI authentication & user management | [phase-03-authentication.md](phase-03-authentication.md) | 2 |
| 4 | RBAC & permission management | [phase-04-rbac.md](phase-04-rbac.md) | 3 |
| 5 | FastMCP server & auth integration (OAuth 2.1) | [phase-05-mcp-server-auth.md](phase-05-mcp-server-auth.md) | 4 |
| 6 | Tool-level authorization | [phase-06-tool-authorization.md](phase-06-tool-authorization.md) | 5 |
| 7 | Resource-level authorization & data isolation (incl. RLS) | [phase-07-resource-level-authorization.md](phase-07-resource-level-authorization.md) | 6 |
| 8 | MCP resources & prompts | [phase-08-resources-prompts.md](phase-08-resources-prompts.md) | 7 |
| 9 | Audit logging & security hardening | [phase-09-audit-hardening.md](phase-09-audit-hardening.md) | 8 |
| 10 | Comprehensive testing & documentation | [phase-10-testing-documentation.md](phase-10-testing-documentation.md) | 9 |

## Architectural decisions that apply to every phase

These decisions are explained in Phase 1. Later phases treat them as fixed unless a review reopens them.

| ID | Decision | Why |
|----|----------|-----|
| ADR-01 | **Two processes, one codebase.** `app/` (FastAPI) is the Authorization Server and admin API. `mcp_server/` (FastMCP) is a separate OAuth Resource Server. Both import the shared `domain/` layer (services, repositories, policies). | MCP transport, HTTP transport and business logic stay separate. The MCP server can scale and be locked down independently. |
| ADR-02 | **Asymmetric JWT signing (ES256 or RS256) published via JWKS.** The MCP server holds only public keys. | A compromised MCP server cannot mint tokens. Keys can rotate by `kid`. |
| ADR-03 | **Distinct audiences, both configurable:** `API_AUDIENCE` (default `hr-api`) for API tokens. `MCP_RESOURCE_URI` (the canonical MCP endpoint URL, e.g. `http://localhost:8001/mcp`) for MCP tokens (RFC 8707). In these docs "`hr-mcp`" is shorthand for `MCP_RESOURCE_URI`. A token for one is rejected by the other. | Prevents token replay across services (confused deputy). |
| ADR-04 | **Effective permissions = DB permissions ∩ token scopes** (for MCP tokens; API tokens carry no scopes and use DB permissions). `require_scopes` gates tool visibility and invocation. The `PrincipalLoader` re-resolves DB permissions on every request and intersects them with the token's `scope`. | Revoking a role takes effect immediately. A client can never exceed what the user consented to, even on paths without a scope gate (resources, custom checks, record-level scope widening). |
| ADR-05 | **Authorization lives in the domain layer.** Tools and routes are thin adapters. Every service method takes a `Principal` built from the verified token, never from tool arguments. | Satisfies "authorization inside service/repository layer". Prompt injection cannot forge an identity. |
| ADR-06 | **Multi-tenant from day one** (`organizations` table, `org_id` on tenant data) plus **PostgreSQL RLS** as defense in depth, using a non-superuser, non-owner runtime DB role. | Makes cross-tenant tests possible. RLS still holds if an application filter is missed. |
| ADR-07 | **Deny by default.** A tool, route or resource without a declared policy fails registration (startup check). A permission missing from the resolved set means deny. | Forgetting a check becomes a startup error, not a vulnerability. |
| ADR-08 | **No Redis initially.** Refresh tokens and revocation are in Postgres. Rate limiting is in-process. Redis is added only if we run more than one replica (documented trigger). | Follows the rule "Redis only if a concrete requirement justifies it". |
| ADR-09 | **Integration tests run against real PostgreSQL** (testcontainers, falling back to a compose service). MCP security tests run over **real streamable HTTP**, not the in-memory transport. | In-memory transport can bypass HTTP auth, and mocked authorization tests prove nothing. |
| ADR-11 | **Tenant resolution and identity tables.** `username` and `email` are **globally unique**, so login needs no org selector. Login lookup goes through one narrow `SECURITY DEFINER` function (`authn.lookup_login(citext)`, owned by the minimal NOLOGIN role `hr_auth`, so it keeps working under FORCE RLS), because RLS hides `users` until the tenant is known. For authenticated requests, the tenant GUC is set **from the verified token's `org` claim before** the user row is loaded. If the claim is forged, RLS returns zero rows and the request fails closed. Identity/session tables (`refresh_tokens`, `oauth_*`) are not tenant tables. They are looked up only by hashed secret. | Without this, RLS makes login impossible or forces a BYPASSRLS runtime role, which would defeat ADR-06. |
| ADR-12 | **Identity is resolved per JSON-RPC request** from the bearer token on *that* HTTP request. It is never cached on, or derived from, the MCP session (`Mcp-Session-Id`). | MCP spec security guidance: session IDs are not authentication. Tokens can expire or be revoked mid-session. |
| ADR-13 | **No token exchange, no passthrough.** The MCP server calls the domain in-process. It never forwards the client's token and never calls the FastAPI API. Trust boundaries: (1) the client trusts the AS for login, (2) the MCP server trusts only signatures from the AS JWKS + `iss` + `aud`, (3) the domain trusts only a `Principal` built by `PrincipalLoader`. | Removes a whole class of confused-deputy and audience-confusion bugs. If a downstream service is ever added, use RFC 8693 token exchange with a new audience. |
| ADR-14 | **Every admin operation is tenant-scoped from the phase that introduces it** (Phase 3 onward), not retrofitted in Phase 7. Roles and permissions are global definitions, but *assignments* are only allowed when actor and target share an org. | Otherwise phases 3–6 ship a cross-tenant admin API. |
| ADR-10 | **Verify framework APIs before coding.** Each phase that touches FastMCP or FastAPI starts with a "version spike" that pins versions and records the exact APIs used in `docs/framework-notes.md`. | Follows "do not invent framework APIs". FastMCP's auth APIs have changed across major versions. |

## Quality gates (every phase)

- `ruff check` and `ruff format --check` pass. `mypy --strict` passes on `app/`, `domain/`, `mcp_server/`.
- `pytest` passes, including all tests from earlier phases (no regressions).
- `alembic upgrade head && alembic downgrade base && alembic upgrade head` succeeds (from Phase 2 on).
- No secrets in the repo (`gitleaks` or `detect-secrets` pre-commit hook).
- A phase report is written to `docs/phase-reports/phase-NN.md` using the template below.

## Phase report template

```markdown
# Phase NN Report: <name>
## What was implemented
## Files created / modified
## Architectural decisions (new or changed ADRs)
## Tests executed (command + scope)
## Test results (counts, coverage, notable output)
## Remaining issues / known gaps / deviations from project.md
## Next phase
```

## Deliberate deviations from project.md (each must be confirmed in review)

1. **Extra tables:** `organizations`, `attendance_records`, `leave_types`, `leave_requests`, `refresh_tokens`, `oauth_clients`, `oauth_authorization_codes`, `org_policies` (Phase 8). The listed tools cannot work without them. Signing keys come from env/secret files, not a table.
2. **`employees.department` is a `department_id` FK**, not free text (normalization).
3. **Extra permissions:** `leave:create` (employees must be able to submit leave), `user:manage`, `role:manage`, `rbac:read`. The spec's Employee role has no permission that covers `submit_leave_request`. (Attendance is read-only in v1, so there is no `attendance:write`.)
6. **`username` and `email` are globally unique** (ADR-11), not per-org.
7. **`get_user_permissions` is callable by every user for themselves.** Querying other users needs `rbac:read` (admin).

## Risk register & gates
- Risks R-01 to R-03 are accepted with conditions, and R-04 is Gate G5. See [../security/risk-register.md](../security/risk-register.md). The register's conditions are acceptance criteria of the owning phases.
- **Gate G5** (end of Phase 5): FastMCP behaviour verified against the installed version. Phase 6 cannot start until it passes.

## Review history
- 2026-12-17: Phase 1 approved with conditions (see [../phase-reports/phase-01.md](../phase-reports/phase-01.md)). Risk register created.
- 2026-12-17: cross-phase consistency and security audit. See [REVIEW-2026-12-17.md](REVIEW-2026-12-17.md). ADR-03/04 revised, ADR-11 to ADR-14 added.
4. **Roles are additive.** HR users hold `employee` + `hr`, and admins hold `employee` + `admin`. This is how HR staff get `get_my_attendance` (`attendance:read`), which the HR mapping lacks.
5. **`deactivate_employee` requires `employee:delete`** (admin only). It is a soft delete (`employment_status = 'inactive'`, user disabled, tokens revoked).
