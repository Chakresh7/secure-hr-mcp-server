# Gate G5: FastMCP Behaviour Verification (risk register R-04)

**Date:** 2026-12-18. **Versions:** fastmcp 4.2.10, mcp SDK 2.3.0, starlette 1.10.0.
**Method:** source review of the installed package, plus 22 executable contract tests (`tests/mcp/test_fastmcp_contract.py`) against a real FastMCP server under uvicorn over streamable HTTP (JWKS over HTTP, raw JSON-RPC client with controlled headers and session IDs). The suite passed 3 of 3 consecutive runs and is now a permanent CI regression test.

**Result:** G5.1–G5.4 **match** the approved architecture (G5.4 is stronger than required). G5.5 **differs**: FastMCP's `JWTVerifier` is weaker than our layer-0 policy. Implementation was stopped per the approval conditions. The user approved revision R5-1 (Option A) on 2026-12-18. Options B (re-validate in middleware) and C (accept the risk as R-05) were declined.

## Evidence

| Item | Expected | Observed in 4.2.10 | Verdict | Tests |
|------|----------|--------------------|---------|-------|
| **G5.1** auth ordering | Token verified before any handler; L2 denial observable to our audit middleware | `RequireAuthMiddleware` (HTTP layer) returns 401 before any MCP handler or middleware runs: missing token → 401 without `error`, invalid → 401 `error="invalid_token"`, both with `resource_metadata=` pointing at the PRM document. Component `auth=` checks run **inside** the FastMCP middleware chain, so our `on_call_tool` middleware sees a denial as `NotFoundError` from `call_next`. | ✔ Match | `test_g5_1_*` (3) |
| **G5.2** discovery + invocation | Unauthorized tools hidden and uncallable | `tools/list` filters by `auth=`. A direct `tools/call` of a filtered tool raises `NotFoundError("Unknown tool")`, **identical to a nonexistent tool** (no existence oracle). | ✔ Match | `test_g5_2_*` |
| **G5.3** resources, templates, prompts | Component auth applies to all three | `resources/list`, `resources/templates/list`, `prompts/list` filter. `resources/read` (static and template) and `prompts/get` deny; a denied resource is indistinguishable from a missing one. Protected content never appears in errors. | ✔ Match | `test_g5_3_*` |
| **G5.4** per-request identity | Token of the *current* HTTP request on every JSON-RPC call; nothing cached on the session | `get_access_token()` reads the current request's scope first (by design, FastMCP issue #1863). The same user presenting a narrower token mid-session is evaluated with the **new** token. **Stronger than required:** the SDK binds each session to the authenticated principal, so another principal's token on an existing `Mcp-Session-Id` → **404 "Session not found"** (session hijack impossible). An invalid token mid-session → 401. | ✔ Match (stronger) | `test_g5_4_*` (3) |
| **G5.5** JWT verifier | ES256 + JWKS `kid`; `iss`/`aud` enforced; missing `aud` rejected | ✔ Algorithm pinned (`alg=none`, HS256 rejected); JWKS `kid` selection across current and previous keys; foreign key with a known `kid` rejected; wrong/missing `iss` and `aud` rejected; expired and not-yet-valid rejected. **✘ Gaps:** (1) a token **without `exp`** is accepted (never expires); (2) a **multi-audience** token containing our audience is accepted; (3) `typ` is ignored and `sub`/`jti`/`iat` are optional. | **✘ Differs** | `test_g5_5_*` (11), `test_gap_*` (3) |

### Additional findings (no deviation, recorded for later phases)
- **STDIO transport skips all component `auth=` checks** (`_get_auth_context()` returns `skip_auth=True`). That is consistent with the plan (streamable HTTP only; STDIO dev mode only with `ENVIRONMENT=dev`). Our own L1/L3 layers still fail closed without a token.
- **PRM path** is RFC 9728 path-suffixed: `/.well-known/oauth-protected-resource/mcp`.
- **`RemoteAuthProvider(token_verifier=…, authorization_servers=[…], base_url=…)`** accepts any `TokenVerifier` subclass, so a custom verifier keeps PRM, 401 challenges and `get_access_token()` working.
- **Built-ins useful later:** `http_app(allowed_origins=…, host_origin_protection=…)` for Origin/DNS-rebinding protection (Phase 9); `FastMCP(resource_security=…)` rejects path traversal and null bytes in resource URIs by default (Phase 8); `mask_error_details` (Phase 6 error hygiene).

## Revision R5-1: **approved 2026-12-18 (Option A)**

**Decision R5-1: layer 0 uses our own verifier, not `JWTVerifier`.**
Add `mcp_server/auth/verifier.py: HrTokenVerifier(TokenVerifier)`. Its `verify_token()` calls the **same strict validation as the API** (`core.security`), returning a FastMCP `AccessToken(token, client_id, scopes, expires_at, subject, claims)`. It is wrapped in `RemoteAuthProvider` for PRM and challenges.
- **Requires a small refactor:** split `core.security` into a *signer* (FastAPI only: private key) and a *verifier* (public keys only), so the MCP process never holds a private key (ADR-02 unchanged).
- **Verification keys come from the AS JWKS** (`JWKS_URI`, configuration only, never from token headers):
  - Cached with a TTL.
  - Refetched on an unknown `kid` at most once per 30 s, so `kid` spraying cannot DoS the AS.
  - Fail closed if JWKS is unreachable and no cached key matches.
- **MCP-specific requirements on top of the shared rules:** `aud == MCP_RESOURCE_URI` exactly; `client_id` and `scope` claims present.
- **Effect:** the three gaps are closed at L0. One validation implementation for API and MCP (no drift). Nothing is weakened.

**Alternative considered (rejected):** keep `JWTVerifier` at L0 and re-validate the token in our principal middleware. End-to-end it would still be secure, but L0 would admit never-expiring tokens into the MCP stack, and two verifiers with different rules would have to stay in sync.

**Plan consequences if approved:**
- Phase 5 plan: replace "configure FastMCP's JWT verifier" with `HrTokenVerifier`. Contract tests stay as-is (the `test_gap_*` tests keep documenting `JWTVerifier`). New tests show `HrTokenVerifier` rejects all three gap cases over HTTP.
- Phase 6 plan: audit middleware classifies a `NotFoundError` on `call_next` as *denied* (tool exists in our registry, scope missing) or *unknown tool*, using the tool policy registry and the token's scopes.
- R-04 becomes **Passed** once `HrTokenVerifier` is in and its tests are green.

## Outcome (2026-12-18): **Gate passed**
`mcp_server/auth/verifier.py::HrTokenVerifier` runs L0 (shared `core.security.TokenValidator`, JWKS keys via the rate-limited `JwksCache`) and L1 (`PrincipalLoader`) at the HTTP layer on every request. Over live HTTP against the real AS (`tests/mcp/test_mcp_auth.py`):
- G5.5 gap cases → **401**: no `exp`, multi-audience, `typ=JWT`, missing `jti`, missing `sub`.
- MCP-specific cases → **401**: missing `client_id`, missing `scope`, unregistered client, API (`hr-api`) token replayed at MCP.
- Classic attacks → **401**: wrong issuer, expired, unknown `kid`, `jku` header, attacker key with a known `kid`, forged `org`, stale `token_version`, disabled user, inactive client, and revocation mid-session.

Unit tests cover the JWKS cache: `kid`-spray rate limit, rotation pickup, fail-closed, bounded staleness, single-flight fetch, and rejection of mislabelled or private JWKS keys.
