# Phase 05 Report: FastMCP Server & Authentication Integration

**Status:** Complete. **Gate G5 passed.** Awaiting review.

## What was implemented
- **Gate G5** (risk R-04): FastMCP 4.2.10 verified with 22 permanent contract tests over real HTTP ([g5-verification.md](../security/g5-verification.md)).
  - G5.1–G5.4 match; G5.4 is stronger than required, since sessions are bound to the principal.
  - G5.5 differed (`JWTVerifier` gaps). Implementation stopped, and you approved **revision R5-1 (Option A)**.
- **`HrTokenVerifier`** (R5-1, `mcp_server/auth/verifier.py`). Runs at the HTTP layer on every request:
  - **L0:** the same strict validation as the API (`core.security.TokenValidator`); keys come from the AS JWKS through `JwksCache` (TTL, unknown-`kid` refetch at most every 30 s, bounded staleness, fail closed, thumbprint-checked keys).
  - **L1:** `PrincipalLoader` (user active, `token_version`, client active, DB permissions ∩ token scopes).
  - Failures → standard `401 invalid_token`, so clients re-authenticate. The verified `Principal` travels on `HrAccessToken`.
- **`core/security.py` split:** a signer (API only, private key) and `TokenValidator` (public keys only). `public_keys_from_jwks()` accepts only P-256 signing keys whose `kid` is their own thumbprint and rejects private key material.
- **OAuth 2.1 authorization server** (`app/auth/oauth.py`, `app/api/routes/oauth.py`, `app/auth/pages.py`):
  - RFC 8414 metadata. `/oauth/authorize`: PKCE S256 only, `state` required, RFC 8707 `resource` required; redirect URIs exact-match except registered loopback with a varying port; client and redirect errors are never redirected (no open redirector).
  - The request is HMAC-signed with a 5-minute expiry, bound to a CSRF cookie (`HttpOnly`, `SameSite=Strict`) and re-validated on POST.
  - Login reuses the timing-safe `verify_credentials` and the login rate limits.
  - The page has a strict CSP (`form-action` limited to self + the redirect origin), `X-Frame-Options: DENY` and `no-store`; RFC 9207 `iss` goes in every response.
  - `/oauth/token`: `authorization_code` (single use, 60 s TTL, any failure burns the code, replay revokes the issued family) and `refresh_token` (shared `rotate()`: reuse detection, audience and client binding, scopes re-intersected with current DB permissions, scope can't be widened).
  - `/oauth/revoke` (RFC 7009: only the caller client's tokens, no oracle).
- **MCP server** (`mcp_server/`): FastMCP + `RemoteAuthProvider` (RFC 9728 metadata).
  - `RequestContextMiddleware`: per-request principal + tenant-bound transaction (ADR-12), commit before response, rollback on error.
  - `DomainErrorMiddleware`: safe `code: message (request_id)` errors; internal reasons only logged.
  - `mask_error_details`, `strict_input_validation`, `/healthz`, and a `whoami` tool (no arguments; identity comes only from the token). Streamable HTTP only.
- **`AuthService` refactor:** `verify_credentials()`, `rotate()` and `issue_pair()` are shared by `/auth/*` and OAuth, so there's one implementation of each security-critical step.
- **MCP client** (`mcp_client/`):
  - `oauth.py`: MCP discovery (401 → PRM → AS metadata with issuer check), PKCE, callback validation (state in constant time, RFC 9207 `iss` against mix-up, duplicate parameters rejected), exchange, refresh, revoke.
  - `client.py`: CLI `login | whoami | tools | call | logout` with a one-shot loopback listener and an owner-only token file.
  - `rpc.py`: raw JSON-RPC.
- **Docker:**
  - Non-root single image (`base`) for `api` and `mcp`; one-shot `migrate`; opt-in `seed` (profile `demo`, `tools` stage with dev-only packages).
  - The MCP container gets **no key**, only the internal `JWKS_URI`. Ports bound to 127.0.0.1.
- **Settings:** `JWKS_URI`, JWKS cache TTL/interval, `OAUTH_REQUEST_KEY` (≥ 32 characters, required outside dev/test; an empty value counts as unset), code/request TTLs, MCP host/port.
- **Layer contracts:** `app` and `mcp_server` must never import each other (new independence contract). Both sit above `domain`.

## Files created / modified
- **New:**
  - `app/auth/{oauth,pages}.py`, `app/api/routes/oauth.py`
  - `mcp_server/{server,context,__main__}.py`, `mcp_server/auth/{jwks,verifier}.py`, `mcp_server/middleware/request_context.py`, `mcp_server/tools/system.py`
  - `mcp_client/{oauth,client,rpc}.py`
  - `Dockerfile`, `.dockerignore`
  - Tests: `tests/mcp/{contract_server,conftest,test_fastmcp_contract,test_mcp_auth,test_e2e_oauth}.py`, `tests/api/test_oauth.py`, `tests/unit/test_phase5_units.py`, `tests/support/live.py`
  - Docs: `docs/security/g5-verification.md`, this report
- **Modified:**
  - `core/{security,config}.py`, `app/auth/service.py`, `app/services.py`, `app/main.py`, `app/api/routes/{auth,public}.py`, `domain/repositories/tokens.py`
  - `docker-compose.yml`, `pyproject.toml` (+python-multipart; mypy/import-linter/coverage cover `mcp_server`, `mcp_client`), `uv.lock`
  - `tests/unit/test_security_primitives.py`
  - Docs: `README.md`, `.env.example`, `docs/framework-notes.md`, `docs/security/risk-register.md`, `docs/implementation-plan/phase-05-mcp-server-auth.md`

## Architectural decisions
| Decision | Reason |
|----------|--------|
| **R5-1: own `TokenVerifier` on the shared validator** (approved) | Closes the G5.5 gaps at L0. One validation implementation for API and MCP. |
| **L1 runs inside the verifier, not in MCP middleware** | Revoked or disabled identities get an HTTP 401 that triggers the standard re-auth flow, instead of an in-protocol error after the session is established. |
| **Token family derived from the code hash** (`uuid5`) | Lets code replay revoke the first redemption's tokens without a schema change (migration numbering stays as planned). |
| **Any failed code exchange burns the code** | Single use, no retries. The cost (the user retries login) is negligible against 60-second codes. |
| **The OAuth token endpoint uses the RFC 6749 error format**, not problem+json | Protocol compliance. Clients parse `error`. |
| **No STDIO transport** (the plan allowed a dev-only mode) | FastMCP skips component auth on STDIO (G5 finding); not offering it removes the risk entirely. |
| **Demo seeding in a separate `tools` image stage** | The runtime image contains no dev-only packages (smaller attack surface). |

## Defects found and fixed during this phase
1. **`JwksCache` could turn a JWKS outage into a 500.** Only some exception types were caught, so a raw connection error escaped token verification instead of failing closed with a 401. Found by a unit test written for exactly this; refresh failures now never escape.
2. **Planned seeding inside the runtime container could not work** (Faker is dev-only). Fixed with the `tools` stage and the `seed` profile instead of adding dev packages to production.

## Tests executed
- `uv run pytest` (full suite, real PostgreSQL, live uvicorn servers), `ruff`, `ruff format`, `mypy` (strict, 79 files), `lint-imports` (3 contracts).
- **Docker end to end:** build → `db`/`migrate`/`api`/`mcp` healthy → seed through the profile → host-side discovery + PKCE + login + exchange + MCP `whoami` for three users → real CLI `whoami`, `tools`, forced-expiry auto-refresh, `logout` → isolation checks. Then full teardown.

## Test results
- **Full suite: 363 passed, 0 failed** (187 security-marked). Phase 5 added 22 contract, 25 MCP auth, 37 OAuth, 2 end-to-end and 21 unit tests (coverage ~93% overall).
- **Plan test table, all ✔:**
  - No token → 401 + `resource_metadata`.
  - PRM lists the AS.
  - Valid token → `whoami` with **DB** permissions.
  - API token, wrong issuer/key, `alg=none`/`jku`, expired → rejected.
  - Disabled user, stale version, forged `org` → rejected at L1.
  - Scope intersection.
  - PKCE mismatch, code reuse, redirect mismatch, missing `resource` → errors.
  - Headless end-to-end flow.
  - Domain exception → safe error.
  - Mid-session revocation, and session ID ≠ identity (404).
- **Docker results:**
  - Alice gets exactly 4 employee permissions.
  - HR requesting `audit:read` (not held) has it dropped.
  - An admin consenting only to `employee:read` gets only that.
  - An API token at MCP → 401.
  - The MCP container has no key material; services run as non-root `hr`; no error lines in the logs.

## Remaining issues / deviations
1. The consent screen shows permission names, not friendly descriptions. Cosmetic, for a later phase.
2. Audit records for OAuth/MCP events are Phase 9 (decision listeners are ready).
3. The `DomainErrorMiddleware` resource/prompt branches and `current_session()` are not exercised until Phases 6/8.
4. Origin/Host (DNS-rebinding) protection on the MCP endpoint is scheduled for Phase 9 using FastMCP's built-in `allowed_origins`/`host_origin_protection` (found in G5).
5. Phase 5 is **not committed yet**.

## Next phase
**Phase 6: MCP tools & tool-level authorization**: the 17 tools as thin adapters over domain services, a tool→scope registry with a `require_scopes` gate and startup coverage check, discovery-set tests per role, and the audit-ready classification of L2 denials (G5 finding: denials appear as `NotFoundError` in middleware).
