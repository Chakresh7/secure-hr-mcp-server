# Phase 3: FastAPI Authentication & User Management

## Objective
Ship a production-grade auth core: argon2id password hashing, ES256 JWT access tokens with JWKS, rotating refresh tokens with reuse detection, logout and logout-all, `/auth/me`, and admin-only user creation. The token service built here is reused by the OAuth endpoints in Phase 5.

## Prerequisites
Phase 2 approved. Schema has `users.token_version`, `refresh_tokens`, `signing keys` config.

## Scope
**In:** `core/security.py`, `app/auth/*`, `app/api/routes/{auth,admin_users,health}.py`, `app/api/dependencies/auth.py`, app factory, error handling (RFC 9457), login rate limiting (basic version, hardened in Phase 9).
**Out:** permission checks beyond "is admin" bootstrapping (Phase 4 replaces it with real RBAC); OAuth authorize/token (Phase 5).

## Version spike (first task)
Pin and verify `fastapi`, `pydantic`, `pydantic-settings`, `pyjwt[crypto]` (or `joserfc`), `argon2-cffi`, `slowapi`. Record the exact APIs used in `docs/framework-notes.md`. **Decision: PyJWT** (mature, explicit `algorithms=`, `PyJWKClient` for consumers). `python-jose` is avoided because it is unmaintained.

## Design decisions
| Decision | Rationale |
|----------|-----------|
| **argon2id** via `argon2-cffi` `PasswordHasher` (memory 64 MiB, t=3, p=4; tunable via settings). `check_needs_rehash` on login | OWASP-recommended. Parameters can be upgraded transparently. |
| **Constant-time miss path:** when the user is not found, verify against a dummy hash | Prevents username enumeration through timing. |
| **Login lookup through `auth_lookup_login()`** (Phase 2). After a successful password check, the service sets the tenant GUC to the user's `org_id` before any other query in that transaction | Works under RLS without BYPASSRLS (ADR-11). |
| **Refresh tokens are audience-bound.** `/auth/refresh` accepts only `audience=hr-api` RTs. `/oauth/token` accepts only MCP RTs for the same `client_id` | A stolen API RT cannot mint MCP tokens, and the reverse. |
| **Admin user operations are tenant-scoped now** (ADR-14). Create/list/get/update/disable filter `org_id = principal.org_id`. A target in another org → 404 | Do not wait for Phase 7. The admin API is the highest-value cross-tenant target. |
| **Generic error** `invalid_credentials` for wrong user, wrong password and disabled user | No account-state disclosure. The audit log records the real reason. |
| **Access JWT ES256, 15 min, `kid` header**. Claims: `iss, sub, aud, iat, nbf, exp, jti, org, ver` | Short-lived, verifiable by third parties through JWKS, rotatable. |
| **Refresh token = 256-bit random opaque string.** Only `sha256(token)` is stored, with `family_id`, `expires_at`, `used_at`, `revoked_at` | Leaking the DB does not leak usable tokens. Opaque tokens can be revoked server-side. |
| **Rotation + reuse detection:** a valid RT is marked `used_at`, and a new RT is issued in the same family. Reusing a used RT revokes the entire family and writes an audit event `auth.refresh_reuse_detected` | OAuth 2.1 / BCP for public clients. Detects stolen tokens. |
| **Per-request user check in the `get_current_principal` dependency:** load the user, require `is_active`, require `ver == token_version` | Disabled users and "logout everywhere" take effect immediately despite stateless JWTs. One indexed PK lookup (later merged with the permission load in Phase 4). |
| **Refresh token delivered in the JSON body** (API clients), with an optional `HttpOnly; Secure; SameSite=Strict` cookie mode behind a setting | API-first. Cookie mode ready for a browser admin UI. |
| **No self-registration.** `POST /admin/users` only. Bootstrap the first admin with `scripts/create_admin.py` | Spec: "restricted or administrative". |
| **Password policy:** min length 12, checked against a small breached/common list, max 128 (prevents argon2 DoS) | NIST 800-63B style. |

## Tasks
1. `core/security.py`
   - `KeyRing`: loads the active private key and previous public keys from PEM (env/secret file), exposes `sign(claims)` and `jwks()`.
   - `TokenService.issue_access_token(user, audience, scopes=None, client_id=None)` and `decode(token, audience)` with strict options (`require=["exp","iat","sub","aud","iss","jti"]`, leeway 30 s, `algorithms=["ES256"]`).
2. `app/auth/passwords.py`: hasher wrapper, policy validator.
3. `app/auth/refresh_tokens.py`: `RefreshTokenService.issue`, `rotate`, `revoke_family`, `revoke_all_for_user`. `rotate` runs in a single transaction with `SELECT ... FOR UPDATE` to stop concurrent double-use races.
4. `app/auth/service.py`: `AuthService.login`, `refresh`, `logout`, `logout_all`, `change_password` (bumps `token_version`, revokes all families).
5. `app/api/dependencies/auth.py`: `bearer_scheme` (`HTTPBearer(auto_error=False)`), `get_current_principal` → `Principal` (permissions are empty until Phase 4).
6. Routes: `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/logout-all`, `/auth/me`, `/auth/change-password`, `/.well-known/jwks.json`, `/admin/users` (CRUD + disable, temporarily guarded by an `is_admin` role check that Phase 4 replaces), `/healthz`, `/readyz`.
7. `app/main.py` app factory: lifespan (engine, keyring), exception handlers mapping `DomainError` → problem+json, request-id middleware, and CORS (strict allow-list from settings; nothing by default).
8. Login rate limit: 5/min per IP+username and 20/min per IP (slowapi, in-memory; ADR-08).
9. `scripts/create_admin.py`.

## Files created / modified
`core/security.py`, `core/exceptions.py`, `domain/principal.py`, `domain/errors.py`, `app/main.py`, `app/auth/{passwords,refresh_tokens,service}.py`, `app/api/dependencies/{db,auth}.py`, `app/api/routes/{auth,admin_users,health,wellknown}.py`, `app/schemas/{auth,users}.py`, `scripts/create_admin.py`, `tests/unit/test_passwords.py`, `tests/unit/test_tokens.py`, `tests/integration/test_auth_api.py`, `tests/security/test_token_attacks.py`.

## Tests (the required authentication tests from project.md §11)
| Test | Expected |
|------|----------|
| Valid login | 200, access token decodes with correct `iss/aud/sub/org/ver`, and an RT row exists (hashed). |
| Invalid credentials (wrong password, unknown user) | 401 `invalid_credentials`, same body. Timing within tolerance (smoke check, not a strict timing assertion). |
| Disabled user: login | 401 generic. |
| Disabled user: existing access token | 401 on `/auth/me`. |
| Expired token | 401 (freezegun or a token minted with a past `exp`). |
| Invalid signature (token signed by another key) | 401. |
| `alg=none` / HS256-with-public-key confusion | 401. |
| Wrong `aud` (an `hr-mcp` token on the API) | 401. |
| Wrong `iss` | 401. |
| Refresh rotation | New RT works. The old RT is now "used". |
| Revoked refresh token (after logout) | 401. |
| Refresh reuse detection | Reusing an old RT → 401 **and** the newest RT in the family is also revoked. |
| Concurrent refresh of the same RT | Exactly one succeeds (asyncio.gather). |
| Logout-all | Existing access tokens rejected (`ver` mismatch). All RTs revoked. |
| Change password | Old password fails. `token_version` bumped. |
| Admin creates user | 201 for an admin. 403 for an employee. Password hash is never present in any response. |
| JWKS | Contains `kid`, `kty=EC`, `crv=P-256`, no private parameters. |
| JWT header attacks: unknown `kid`, `jku`/`x5u`/embedded `jwk` header | 401. Keys come only from the local keyring, and header-supplied key URLs are ignored. |
| An MCP-audience RT presented to `/auth/refresh` | 401. |
| Org A admin GET/PATCH/disable an org B user | 404. |
| Access token after logout (non-"all") | Still valid until `exp` (documented, ≤15 min, **R-01**). The logged-out RT → 401. After logout-all: 401. |
| R-01: password change / user disable → the same access token | 401 immediately (`ver`/`is_active` check). |
| R-01: TTL validator | `ACCESS_TOKEN_TTL` > 15 min (API) or `MCP_ACCESS_TOKEN_TTL` > 10 min rejected when `ENVIRONMENT != dev`. |

## Acceptance criteria
- [ ] All tests green on real Postgres. Phase 2 tests still green.
- [ ] No endpoint response contains `password_hash`, refresh token hashes, or stack traces.
- [ ] `grep` over logs from the test run shows no raw tokens or passwords (helper test asserts this using a log-capture fixture).
- [ ] The decision "PyJWT + ES256" and its API usage are recorded in `framework-notes.md`.

## Risks
- **Clock skew between the API and MCP containers:** 30 s leeway, NTP in deployment docs.
- **Key rotation:** JWKS serves N and N-1 keys. A runbook goes in the README (Phase 10).
