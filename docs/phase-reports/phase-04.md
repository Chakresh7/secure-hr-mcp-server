# Phase 04 Report: RBAC & Permission Management

**Status:** Complete. Awaiting review.

## What was implemented
- **Central policy engine** (`domain/policies/engine.py`, singleton `POLICY` in `registry.py`):
  - `authorize(principal, *permissions)`: coarse check against *effective* permissions.
  - `authorize_action(principal, action, target) → Grant(scope, reason)`: record-level rules. Interface as fixed in Phase 1 §6; `Scope.SELF` / `Scope.ORG` are ready for Phase 7 repositories.
  - Deny by default: an action without a rule raises `PolicyNotDefined` (500, logged), and `assert_complete()` at startup fails if any `Action` lacks a rule.
  - Every decision, allowed or denied, is published to listeners (the audit hook for Phase 9). A failing listener can never change a decision.
  - First rule, `READ_USER_PERMISSIONS`: self is always allowed, others need `rbac:read`.
- **One authorization path:** the Phase 3 `guards.ensure_permissions` is removed. Route guards (`require_permission`) and services (`UserService`, `RbacService`) both call `POLICY` (defense in depth).
- **Startup catalogue check** (`domain/policies/catalog.py`): the app refuses to start if the database's permissions, roles or role→permission matrix differ from `domain/policies/permissions.py`.
- **RBAC admin API** (`/api/v1/admin`):
  - `GET /roles`, `GET /permissions` (`rbac:read`).
  - `GET /users/{id}/permissions` (policy rule).
  - `PUT/DELETE /users/{id}/roles/{role}` (`role:manage`; role validated as the `RoleName` enum).
- **Role administration rules** (`domain/services/rbac_service.py`):
  - Same organization only (ADR-14); another tenant → 404, nothing written.
  - Idempotent assign and revoke.
  - Any change bumps the target's `token_version`: old access tokens → 401 at once, and the next refresh carries the new permissions (R-01).
  - No removing your own admin role.
  - Last-active-admin guard, shared with *user disable* (that closes a gap in Phase 3, where two admins could disable each other).
- **Migration helper** (`database/migration_helpers.py`): `bump_token_version_for_role_sql(role)` for any future `role_permissions` change. It loops over organizations setting the tenant context, so it works under forced RLS, and it validates the role name.

## Files created / modified
- **New:**
  - `domain/policies/{engine,registry,catalog}.py`, `domain/policies/rules/users.py`, `domain/repositories/rbac.py`, `domain/services/rbac_service.py`
  - `app/api/routes/admin_rbac.py`, `app/schemas/rbac.py`, `database/migration_helpers.py`
  - Tests: `tests/unit/test_policy_engine.py`, `tests/api/test_rbac.py`, `tests/integration/test_catalog_and_helpers.py`
- **Modified:**
  - `app/main.py` (startup checks, router), `app/services.py`, `app/api/dependencies/core.py`, `domain/services/user_service.py`
  - `tests/support/accounts.py` (accounts with no roles)
- **Deleted:** `domain/policies/guards.py`
- **Docs:** `README.md`, `docs/framework-notes.md`, `docs/security/risk-register.md`

## Architectural decisions
| Decision | Reason |
|----------|--------|
| The engine is a process-wide singleton built at import, with a completeness check at startup | One decision point for API and (Phase 5) MCP. Forgetting a rule fails at startup, not in production traffic. |
| The startup check also compares the **role→permission matrix**, not just names | A silently widened role (e.g. `employee` gaining `audit:read`) is privilege escalation. Changes must arrive as code + migration together. |
| Role changes revoke **access tokens** (`token_version`) but keep **refresh tokens** | Permissions change immediately without logging users out. The next refresh reads the current version and permissions. |
| Last-admin guard uses a **per-org advisory transaction lock**, not row locks | Found by test: row locks over a join are raceable under READ COMMITTED (details in framework-notes). The lock is shared by role revoke and user disable. |
| `GET /admin/users/{id}/permissions` is reachable by every authenticated user, but the **policy rule** limits it to self unless `rbac:read` | Matches the plan's `get_user_permissions` tool semantics. The decision lives in the engine, not the route. |

## Defect found and fixed during this phase
- **Race in the last-admin guard** (the first implementation used `SELECT … JOIN … FOR UPDATE`). Two admins demoting each other at the same time could both succeed, leaving the organization with **no admin**. The concurrency test failed in 2 of 3 runs.
- **Fix:** an advisory lock plus a fresh-snapshot count. After the fix, 8 of 8 repeated runs passed, and the race tests now run 5 attempts each in every suite run.

## Tests executed
`uv run pytest` (full suite, real PostgreSQL), `ruff check`, `ruff format --check`, `mypy` (strict, 61 files), `lint-imports` (2 contracts).

## Test results
- **256 passed, 0 failed, 0 skipped.** Coverage **93%** overall. `domain/policies` has 100% line coverage (one partial branch in `catalog.py`).
- **Plan test table, all ✔:**
  - Truth table: 3 roles × 17 permissions = 51 cases, plus DB-backed role combinations including additive roles and no roles.
  - Missing authentication → 401 (route coverage now includes the RBAC routes).
  - Employee and HR → admin endpoints 403. Admin → RBAC endpoints 200.
  - Dynamic revocation and assignment with R-01 token invalidation.
  - Undefined policy → `PolicyNotDefined`.
  - Self-demotion → 409. Last-admin guard holds under concurrent demotion *and* concurrent disable.
  - HR/employee self-grant of hr/admin → 403 with the DB unchanged. Cross-tenant grant → 404 with the DB unchanged.
  - Scope intersection (Phase 3 unit test).
  - Catalogue drift (4 variants) → app refuses to start.
  - No permission literals outside `permissions.py` (source scan).
- **R-01:** a `role_permissions` mapping change (migration helper) → holders' tokens 401, non-holders unaffected. The helper is verified under FORCE RLS as `hr_owner`.

## Remaining issues / deviations
1. `PolicyNotDefined` maps to HTTP 500 in every environment. The plan suggested "500 in dev, deny + alert in prod". It *is* a deny; the alerting part comes with Phase 9 logging/audit.
2. Only one record-level rule exists so far. Employee, attendance, leave and department rules arrive in Phase 7, as planned.
3. A request already in flight when its actor is demoted may finish (millisecond window). This is inherent to any check-then-act design. The next request is rejected (`token_version`).
4. Phase 4 work is **not committed yet**.

## Next phase
**Phase 5: FastMCP server & authentication integration**, starting with **Gate G5**: verify FastMCP **4.2.10** behaviour (auth ordering, discovery filtering, resource/template authorization, per-request identity, JWT verifier). Then the OAuth 2.1 Authorization Code + PKCE endpoints, the MCP server as a resource server, principal middleware, and the MCP client. If FastMCP 4.x differs from the plan, I'll stop and revise the plan before implementing.
