# Phase 5: FastMCP Server & Authentication Integration

## Objective
Stand up the FastMCP server as an **OAuth 2.1 Resource Server** that only accepts `aud=hr-mcp` tokens issued by our FastAPI Authorization Server. Explicitly verify the integration against forged, expired, wrong-audience and wrong-issuer tokens. Build the OAuth endpoints and the MCP client.

> project.md: *"Do not assume that an arbitrary FastAPI JWT automatically works with FastMCP. Explicitly implement and verify the token validation integration."* This phase exists to satisfy that requirement.

## Prerequisites
Phase 4 approved. `PrincipalLoader` and `PolicyEngine` exist.

> **G5 result (2026-12-18):** G5.1–G5.4 match; **G5.5 differs** (FastMCP `JWTVerifier` accepts tokens without `exp`, multi-audience tokens, and ignores `typ`/`sub`/`jti`). **Revision R5-1, approved 2026-12-18 (Option A):** layer 0 uses our own `HrTokenVerifier(TokenVerifier)` built on the shared `core.security` validation (public keys from JWKS only), wrapped in `RemoteAuthProvider`. Details: [g5-verification.md](../security/g5-verification.md).

## Gate G5: FastMCP behaviour verification (risk register R-04)
Mandatory. Phase 6 cannot start until **all** of G5.1–G5.5 in [risk-register.md](../security/risk-register.md#r-04-fastmcp-behaviour-verification-gate-g5) are verified against the installed FastMCP version:
- [ ] G5.1 authentication ordering (L0 before handlers; L2 outcome reaches audit)
- [ ] G5.2 discovery filtering **and** direct-invocation denial
- [ ] G5.3 resource, resource-template and prompt authorization
- [ ] G5.4 per-request identity propagation within one MCP session
- [ ] G5.5 JWT verifier (ES256, JWKS `kid`, `iss`/`aud` enforced, missing `aud` rejected)

Spike checks are kept as permanent regression tests in `tests/mcp/test_fastmcp_contract.py`. **Any difference from the approved architecture → stop, update the affected plans and the risk register, get approval, then continue. No workaround may weaken a control.** The phase report must include the G5 evidence table.

## Step 0: FastMCP version spike (mandatory, before any server code)
FastMCP's auth and authorization APIs changed significantly between 2.x and 3.x. Before writing code:
1. Pin the current stable `fastmcp` in `pyproject.toml`. Read its docs and changelog for the installed version.
2. Confirm and record in `docs/framework-notes.md` the **exact** import paths and signatures for:
   - The JWT/JWKS token verifier (expected: `JWTVerifier` with `jwks_uri`, `issuer`, `audience`, `algorithm`, possibly `required_scopes`).
   - Wrapping the verifier so the server publishes Protected Resource Metadata pointing at an external AS (expected: `RemoteAuthProvider` or the equivalent).
   - Reading the verified token inside a tool, resource, prompt or middleware (expected: `get_access_token()` from `fastmcp.server.dependencies` returning `AccessToken` with `.claims`, `.scopes`, `.client_id`).
   - Component-level authorization (expected: `auth=` on `@mcp.tool` with `require_scopes(...)`, and whether unauthorized components are hidden from `list_tools`).
   - Middleware hooks (`on_call_tool`, `on_read_resource`, `on_get_prompt`, `on_list_*`) and how to raise a tool error (`ToolError`).
   - The FastMCP `Client` bearer/OAuth auth helpers and the streamable HTTP transport.
   - **Ordering:** whether component `auth=` checks run *inside* or *before* our middleware's `on_call_tool`. If they run before, L2 denials would never reach the audit middleware. In that case either do L2 in our middleware using the same registry, or add an audit hook at the FastMCP auth layer. Record the result.
   - Whether `get_access_token()` reflects the **current HTTP request's** token on every JSON-RPC call within a long-lived MCP session (ADR-12), and that the verifier enforces `aud` when it is configured (and rejects when `aud` is missing from the token).
   - That the verifier supports **ES256** with JWKS `kid` selection and caches keys with refresh on unknown `kid`.
3. Write a 30-line throwaway spike (in `scratch/`, not committed) proving: a token from our `TokenService` is accepted, and a token with the wrong `aud` is rejected. **If any expected API does not exist, stop and revise this plan before continuing.**

## Scope
**In:** OAuth 2.1 endpoints in FastAPI (`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, AS metadata), MCP server skeleton with auth, principal middleware, DB session lifecycle per MCP request, error mapping, `mcp_client/client.py`, one smoke tool `whoami` (removed or kept as `get_user_permissions(self)` in Phase 6).
**Out:** the business tools (Phase 6).

## Design decisions
| Decision | Rationale |
|----------|-----------|
| **MCP server = Resource Server only.** It never issues tokens and holds only the JWKS URL | Separation of duties. A compromised MCP server cannot mint tokens. |
| **Audience `hr-mcp` set to the canonical MCP server URL** (RFC 8707 `resource` param). The AS rejects authorization requests without a valid `resource` | MCP spec requirement. Stops token replay across resources. |
| **Authorization Code + PKCE (S256 only), public client `hr-mcp-cli`, loopback redirect `http://127.0.0.1/callback`** | OAuth 2.1 for native/CLI clients. No client secret on user machines. |
| **Redirect URI matching:** exact string match, **except** registered loopback URIs (`http://127.0.0.1`, `http://[::1]`), where only the port may vary (RFC 8252 §7.3). `localhost` is not accepted | CLI clients bind an ephemeral port. Exact match everywhere else. |
| **Token scopes = user DB permissions ∩ client `allowed_scopes` ∩ requested scopes**, re-intersected with current DB permissions on every refresh. Refresh tokens are bound to `client_id` + granted `scope` | Least privilege per client. Refresh cannot resurrect a revoked permission. |
| **Disabled clients:** `oauth_clients.is_active = false` rejects authorize, token and refresh. `PrincipalLoader` rejects access tokens whose `client_id` is inactive | Lets us kill a compromised client without disabling users. |
| **The `/oauth/authorize` login page is a minimal server-rendered form**: CSRF token, `state` passthrough, consent screen listing scopes, `X-Frame-Options: DENY`. **The authorization request is validated on GET and again on POST.** Its parameters are carried in a server-signed, 5-minute `auth_request` blob (HMAC with a dedicated key), so the POST cannot swap `client_id`, `redirect_uri`, `scope` or `code_challenge`. The login POST shares the Phase 3 rate limits and the constant-time miss path | Prevents parameter tampering between consent and code issuance. Production would delegate to a real IdP (documented). |
| **Authorization codes:** hashed, single use, 60 s TTL, bound to client, redirect_uri, PKCE challenge and resource. Code reuse revokes tokens already issued from it | Standard code-injection protections (OAuth 2.1 §4.1.3). |
| **Settings:** `OAUTH_ISSUER` (public URL, goes into `iss` and AS metadata), `JWKS_URI` (internal URL the MCP server fetches), `MCP_RESOURCE_URI` (audience and PRM `resource`) | Public and internal URLs differ in Docker. Conflating them breaks either validation or discovery. |
| **Principal middleware (MCP)**: on **every** JSON-RPC request (`call_tool`, `read_resource`, `get_prompt`, `list_*`), read the `AccessToken` of *that* HTTP request, run `PrincipalLoader.load(claims, token_scopes=...)`, and store the result in a request-scoped ContextVar that is reset in `finally`. Nothing is stored on the MCP session (ADR-12) | One identity code path for API and MCP. Revocation and expiry take effect mid-session. |
| **One `AsyncSession` per MCP request**, opened in middleware, committed or rolled back at the end | Matches API semantics. Tenant GUC is set here in Phase 7. |
| **Domain errors → `ToolError` with a safe message + `request_id`.** Unknown exceptions → generic `internal` | No stack traces or SQL reach the LLM. |
| **Transport: streamable HTTP only.** No stdio in production (stdio has no auth boundary) | Auth requires HTTP. stdio dev mode requires `MCP_ALLOW_STDIO_DEV=true` **and** `ENVIRONMENT=dev`. Otherwise the server refuses to start. The dev principal is a seeded *employee*, never an admin. |
| **Client (`mcp_client/client.py`)** uses FastMCP Client OAuth support if the spike confirms it. Otherwise it implements PKCE with `httpx` and passes the bearer token. Tokens are stored in the OS keyring or a 0600 file | Real end-to-end flow for demos. |

## Tasks
1. `app/auth/oauth.py` + `app/api/routes/oauth.py`: AS metadata (RFC 8414), `/oauth/authorize` (GET form, POST login+consent), `/oauth/token` (`authorization_code`, `refresh_token` grants; rotation reuses the Phase 3 service with `audience=hr-mcp`), `/oauth/revoke`.
2. `mcp_server/auth/provider.py`: configure the verifier (`jwks_uri`, `issuer`, `audience`, `ES256`) and the PRM provider per the spike findings.
3. `mcp_server/auth/principal.py`: `current_principal()` accessor (raises `Unauthenticated` if unset). The ContextVar is set by middleware.
4. `mcp_server/middleware/{principal,session,errors}.py`.
5. `mcp_server/server.py`: `create_server(settings) → FastMCP`, register middleware, `whoami` smoke tool, `/healthz` custom route if supported. `__main__` runs uvicorn/streamable HTTP.
6. `mcp_client/client.py`: `login` (PKCE flow), `tools`, `call <tool> --args '{json}'`, `resources`, `read <uri>`, `prompts`.
7. Docker: separate `api` and `mcp` services sharing the image, `mcp` depends on `api` health (JWKS available).
8. Test harness: `tests/mcp/conftest.py` starts the FastAPI app and the MCP server on ephemeral ports (uvicorn in a background thread), plus a `mint_mcp_token(user, scopes, **overrides)` helper using the test keyring.

## Files created / modified
`app/auth/oauth.py`, `app/api/routes/oauth.py`, `app/templates/{login,consent}.html`, `mcp_server/{__init__,server,__main__}.py`, `mcp_server/auth/{provider,principal}.py`, `mcp_server/middleware/{principal,session,errors}.py`, `mcp_client/client.py`, `docker-compose.yml`, `Dockerfile`, `docs/framework-notes.md`, tests below.

## Tests
| Test | Expected |
|------|----------|
| No token → `POST /mcp` | 401 with a `WWW-Authenticate` header containing `resource_metadata`. |
| PRM document | Lists our AS and the resource URL. |
| Valid `hr-mcp` token → `whoami` | Returns `sub`, `org`, and permissions loaded **from DB**. |
| API token (`aud=hr-api`) | Rejected (401). |
| Wrong issuer / wrong key / `alg=none` / expired / `nbf` in future | Rejected. |
| Token for a disabled user (signature valid) | Rejected at L1 (`unauthenticated`). |
| Token with stale `ver` | Rejected at L1. |
| Token `org` ≠ user's org (forged claim with a valid key in tests) | Rejected at L1. |
| Scope intersection | A user without `audit:read` requesting it gets a token without it. |
| OAuth: PKCE mismatch, code reuse, redirect_uri mismatch, missing `resource` | `invalid_grant` / `invalid_request`. |
| E2E: client PKCE flow (headless: test drives the login form via httpx) → tool call | Succeeds. |
| Domain exception inside a tool | Client receives a safe error with `request_id` and no traceback. |
| R-01 on MCP: logout-all, role change, or disable → the same MCP access token | Rejected at L1 on the next call. |
| G5 contract tests (`test_fastmcp_contract.py`) | One test per G5.1–G5.5 item, kept permanently. |
| **Mid-session revocation:** open one MCP session, call `whoami` (ok), disable the user or bump `ver`, call again on the same session | Second call is rejected. |
| **Session ID ≠ identity:** reuse user A's `Mcp-Session-Id` with user B's token | Every call runs as B, or the session is rejected. Never as A. |
| Token with `scope` limited to `employee:read` for an HR user | `whoami` shows effective permissions = `{employee:read}`. |
| Authorize POST with a tampered `redirect_uri`/`scope` versus the signed `auth_request` | Rejected. |
| Loopback redirect with a different port | Accepted. A non-loopback host with a different path → rejected. |
| Refresh after the user lost a permission | New access token lacks the scope. |
| Disabled `oauth_client` | Authorize, token and refresh rejected. Existing access tokens rejected at L1. |
| `iss` = internal URL instead of `OAUTH_ISSUER` | Rejected. |

## Acceptance criteria
- [ ] Spike results recorded. Every FastMCP API used is listed with its version and doc link.
- [ ] All token-attack tests run over **real HTTP**, not the in-memory transport.
- [ ] MCP server config has no private key.
- [ ] README section "API auth vs MCP auth" drafted (finalized in Phase 10).

## Risks
- **FastMCP API mismatch with this plan:** handled by Step 0's stop-and-revise gate.
- **MCP spec revisions (auth section):** target the spec version supported by the pinned FastMCP and record it.
