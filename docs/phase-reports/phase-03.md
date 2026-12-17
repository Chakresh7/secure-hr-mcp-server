# Phase 03 Report: FastAPI Authentication & User Management

**Status:** Complete. Awaiting review.

## What was implemented
- **Tokens** (`core/security.py`): ES256 key ring with RFC 7638 thumbprint `kid`s, JWKS for the active key and retired keys.
  - Strict verification: algorithm pinned; `typ=at+jwt` required (RFC 9068); `jku`/`x5u`/`jwk`/`x5c`/`crit` headers rejected; `kid` must be in the local key ring.
  - Claim checks: `aud` must be one exact string; `iss`, `exp`, `nbf`, `iat`, `sub`, `jti` required; claims are type-checked; 24-hour lifetime cap; 30-second leeway.
- **Passwords** (`core/passwords.py`):
  - argon2id with tunable parameters; `verify()` never raises.
  - Dummy verification for unknown users, so response timing doesn't reveal which usernames exist.
  - Rehash on login when the parameters have been increased.
  - NIST-style policy: 12–128 characters, a deny-list of common passwords, and no username or email inside the password.
- **Auth flows** (`app/auth/service.py`, `/api/v1/auth/*`):
  - Login through `authn.lookup_login()`; wrong password, unknown user and disabled user all give the same error.
  - Opaque refresh tokens (`hrt_…`; only the SHA-256 is stored) with rotation, reuse detection that revokes the whole family, an absolute family lifetime, and audience binding.
  - Logout (revokes the presented refresh-token family, only if it belongs to the caller), logout-all, password change, and `/me`.
- **Per-request principal** (`domain/services/principal_loader.py`, shared with MCP from Phase 5):
  - Sets the tenant context from the token's `org` claim *before* loading the user.
  - Checks `is_active`, `token_version` and (for MCP) the client's `is_active`.
  - Resolves roles and permissions from the database in one query.
  - Intersects permissions with token scopes when scopes are present (ADR-04).
- **Admin user management** (`/api/v1/admin/users`, `user:manage`), tenant-scoped from the start (ADR-14):
  - Create (base `employee` role only), list (keyset cursor), get, update, disable.
  - Disabling bumps `token_version` and revokes all refresh tokens; an admin cannot disable themselves.
  - Another organization's user → 404.
- **HTTP hardening:**
  - RFC 9457 problem+json errors; validation errors never echo submitted values.
  - `X-Request-ID` handling, `Cache-Control: no-store` / `nosniff` / `no-referrer` by default.
  - API docs only in dev; CORS off by default (`*` rejected).
  - Rate limits: login per IP and per IP+username; refresh per IP. In-process, behind the `RateLimiter` interface (R-03).
- **Settings:** issuer and audience settings (must differ), one key source, R-01 lifetime caps outside dev, https and OWASP argon2 minimums in staging/production, `hide_parameters` on the SQL engine outside dev.
- **Migration 0006:** `org_id` (composite FK) on `refresh_tokens` and `oauth_authorization_codes`; `hr_app` may UPDATE only `used_at`/`revoked_at` on them.
- **`scripts/create_admin.py`:** password from an environment variable or a prompt, never an argument.

## Files created / modified
- **New:**
  - `app/{main,services}.py`, `app/auth/service.py`
  - `app/api/{errors,middleware}.py`, `app/api/dependencies/core.py`, `app/api/routes/{auth,admin_users,public}.py`, `app/schemas/{auth,users}.py`
  - `core/{security,passwords,rate_limit}.py`
  - `domain/{errors,principal}.py`, `domain/policies/guards.py`, `domain/repositories/tokens.py`, `domain/services/{principal_loader,user_service}.py`
  - `migrations/versions/0006_token_tenant_binding.py`, `scripts/create_admin.py`
  - Tests: `tests/support/{app_fixtures,accounts}.py`, `tests/api/test_{login,refresh,admin_users,public_and_routes}.py`, `tests/security/test_{token_attacks,auth_under_forced_rls}.py`, `tests/unit/test_security_primitives.py`, `tests/integration/test_create_admin.py`
- **Modified:**
  - `core/config.py`, `database/session.py`, `database/models/token.py`, `scripts/gen_keys.py` (kid = thumbprint)
  - `docker/postgres/roles.sql`, `migrations/versions/0004_*.py` (role fix below)
  - `pyproject.toml` (+email-validator, mypy covers `app`, layer contract, greenlet-aware coverage), `uv.lock`, `tests/conftest.py`, `tests/integration/test_db_security.py`, `tests/unit/test_tooling.py`
  - Docs: `.env.example`, `README.md`, `docs/framework-notes.md`, `docs/security/risk-register.md`, `docs/implementation-plan/{phase-07,08,09,REVIEW}*.md` (migration renumbering)

## Architectural decisions (new or changed)
| Decision | Reason |
|----------|--------|
| **Credential rows carry `org_id`** (migration 0006, composite FK) | Refresh rotation looks a token up by hash before any tenant is known. The stored `org_id` sets the RLS context so the user can be read under forced RLS. Later migrations shift by one: RLS is now 0007, org policies 0008, audit 0009 (plan docs updated). |
| **Real database-backed permission checks now, instead of the plan's temporary "is admin" role check** | Avoids writing code that would be thrown away, and follows "no hardcoded authorization". Phase 4 still builds the policy engine, the RBAC admin API and the startup drift check on top (`ensure_permissions` keeps its signature). |
| **The DB session uses `Depends(scope="function")`** | Commit happens before the response is sent, so a failed commit is a 500, never a false success. |
| **Password hashing lives in `core/`, not `app/auth/`** | The domain's user service needs it, and the layer contract forbids domain → app imports. |
| **The rate limiter is our own small implementation, not slowapi** | Keys depend on the request body (username) and must sit behind the R-03 backend-agnostic interface. One less low-maintenance dependency. |
| **Refresh-token families have an absolute lifetime** | Rotation never extends a session beyond 7 days from login. |
| **Concurrent refresh of the same token:** the first succeeds, the later ones trigger reuse detection and revoke the family | OAuth security best-practice behaviour. A client racing its own refreshes must log in again (documented). |

## Security defects found and fixed during this phase
1. **`hr_owner` inherited `hr_auth`'s cross-tenant RLS policy (Phase 2 role design).**
   - Found by the new forced-RLS test: with FORCE on, the owner role still saw every tenant's users.
   - **Fix:** `GRANT hr_auth TO hr_owner WITH INHERIT FALSE, SET TRUE`, and migration 0004 creates, grants and drops objects in `authn` while `SET ROLE hr_auth`.
   - The runtime role `hr_app` was never affected (no membership; already tested). A test now asserts the role is a member but does not inherit.
2. **Lax cursor decoding:** a garbage cursor silently decoded to an empty string. Decoding is now strict and rejects empty values. The tenant filter prevented any data exposure.

## Tests executed
- `uv run pytest` (unit, integration, API, security; PostgreSQL 16 via testcontainers), `ruff check`, `ruff format --check`, `mypy` (strict, 52 files), `lint-imports` (2 contracts).
- **Manual end-to-end:** real `uvicorn` against a seeded Compose database (migrations 0001–0006, seed, gen_keys), then `curl` calls:
  - `readyz` ok; Alice logs in (Bearer, 900 s); `/me` shows exactly the 4 employee permissions.
  - Alice → admin API: 403. Ada (admin) → admin API: paginated list.
  - Wrong password → generic problem+json. JWKS serves the thumbprint `kid`.
  - The server log was empty. The server and database were torn down afterwards.

## Test results
- **159 passed, 0 failed, 0 skipped.** 69 are security-marked. Coverage **92%** (branch, greenlet-aware).
- Coverage of project.md §11 authentication tests: valid login ✔, invalid credentials ✔, expired token ✔, invalid signature ✔, revoked refresh token ✔, disabled user ✔.
- Additional checks:
  - 25 forged-token variants rejected, all with an identical client-facing message.
  - Refresh reuse revokes the whole family; other families survive.
  - Concurrent refresh: exactly one success.
  - An MCP-audience refresh token is rejected at `/auth/refresh`.
  - Org A admin → org B user: 404 on GET, PATCH and disable, and absent from the paginated list.
  - Every non-public route returns 401 when anonymous (route enumeration).
  - No passwords or tokens in logs or validation errors.
  - The full flow works under forced RLS.
- Failures along the way were test-side, except the two defects above:
  - `.test` email domains rejected by the validator.
  - API fixtures not visible to `tests/security`.
  - FastAPI 0.168 nested routers.
  - PyJWT refusing to create the HS256 forgery.
  - Greenlet-blind coverage.
  - Missing third account for pagination.

## Remaining issues / deviations
1. **Low (accepted with global uniqueness, ADR-11):** an org A admin creating a user can learn that a username or email already exists *somewhere* (409). The message is deliberately generic. Usernames are not secrets, and emails are org-domain-scoped in practice.
2. A user created by an admin has no "must change password" flag. Optional hardening for a later phase.
3. Audit records for auth events are Phase 9. For now, internal rejection reasons are only logged.
4. `principal_loader` client-activity branch (MCP) is untested until Phase 5. Coverage is 80% on that file.
5. R-01: API-side tests are done. MCP-side, role-change and deactivation tests are scheduled in Phases 4, 5 and 7 (risk register updated).
6. Phase 3 work is **not committed yet**. Say if you want it committed.

## Next phase
**Phase 4: RBAC & permission management**, per [phase-04-rbac.md](../implementation-plan/phase-04-rbac.md):
- Central `PolicyEngine` (`authorize` / `authorize_action → Grant`).
- Startup check that the permission enum matches the database.
- RBAC admin API (assign/revoke roles, same-org only, no self-demotion, last-admin guard) with `token_version` bumps.
- The `role_permissions` migration helper (R-01).
