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
| email-validator | (via pydantic EmailStr) | Phase 3 |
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

## Phase 3 findings

- **FastAPI 0.168, `Depends(scope="function")`:** a `yield` dependency with function scope exits *after the endpoint returns but before the response is sent*. The DB session uses it, so a failed commit becomes a 500 rather than a false 200. The default `"request"` scope exits after the response. A request-scoped dependency may not depend on a function-scoped one.
- **FastAPI 0.168, nested routers:** `include_router()` keeps routers nested as `_IncludedRouter`, so `app.routes` no longer lists endpoint routes. Enumerate them with `fastapi.routing.iter_route_contexts(app.routes)`, the same API FastAPI's OpenAPI generator uses. `RouteContext.path` is the effective prefixed path and `.original_route` is the `APIRoute`.
- **PyJWT 2.15:** `jwt.decode(..., algorithms=["ES256"])` pins the algorithm. `options={"require": [...]}` enforces claim presence. PyJWT refuses to *create* an HS256 token keyed with a PEM public key (`InvalidKeyError`), so the algorithm-confusion test builds that forgery by hand with `hmac`. `ECAlgorithm.to_jwk(key, as_dict=True)` produces JWKS entries.
- **argon2-cffi 25.1:** `verify()` raises `VerifyMismatchError`, `VerificationError` or `InvalidHashError`. The wrapper maps all of them to `False`. Hashing and verification run in `asyncio.to_thread` (cffi releases the GIL), so logins don't block the event loop.
- **email-validator:** rejects special-use TLDs such as `.test`. `.example` and `example.com` are accepted. Test data uses those.
- **coverage.py:** SQLAlchemy asyncio switches greenlets, so `concurrency = ["greenlet", "thread"]` is required. Without it, lines after an `await` are missed and coverage is under-reported (the auth service showed 68% instead of 96%).
- **PostgreSQL 16, role grants:** `GRANT hr_auth TO hr_owner WITH INHERIT FALSE, SET TRUE`. With the default INHERIT, `hr_owner` inherited `hr_auth`'s cross-tenant RLS policy on `users`, which undermined FORCE RLS for the owner role (found by `test_auth_under_forced_rls.py`). Objects in schema `authn` are therefore created, granted and dropped while `SET ROLE hr_auth`.
- **base64 cursors:** `base64.urlsafe_b64decode` silently drops invalid characters. Use `b64decode(..., altchars=b"-_", validate=True)` for strict parsing.

## Phase 4 findings

- **PostgreSQL READ COMMITTED + `FOR UPDATE` with joins (race condition, found by test):** `SELECT … FROM users JOIN user_roles … FOR UPDATE OF users` waits for a competing transaction, then re-checks only the *locked* rows (EvalPlanQual). It reuses its original snapshot of the joined `user_roles` rows, so a concurrently removed admin role still looked present, and two admins could demote each other to zero. **Fix:** a per-organization `pg_advisory_xact_lock(hashtextextended('admin-guard:<org>', 0))` taken before counting admins, then the count as a *new* statement (fresh snapshot). Advisory lock functions are executable by `hr_app` by default.
- **SQLAlchemy 2.1:** `conn.execute(insert(T), [])` (an empty parameter list) is deprecated and inserts a defaults-only row. Guard bulk inserts against empty lists.
- **ruff S608 / f-string SQL:** a `# noqa` placed after an opening `f"""` becomes part of the string. Validated identifiers are substituted into a plain template with `.replace()` instead.

## Phase 5 findings (FastMCP 4.2.10, Gate G5)

Full evidence is in [security/g5-verification.md](security/g5-verification.md). APIs verified:
- `fastmcp.server.auth`: `TokenVerifier`, `RemoteAuthProvider(token_verifier, authorization_servers, base_url, …)`, `AccessToken` (adds `claims`), `require_scopes`, `AuthContext`, `run_auth_checks`; `fastmcp.server.auth.providers.jwt.JWTVerifier(jwks_uri|public_key, issuer, audience, algorithm, …)`.
- `fastmcp.server.dependencies.get_access_token()`: reads the current HTTP request's scope first.
- `fastmcp.server.middleware.Middleware` hooks: `on_message`, `on_request`, `on_call_tool`, `on_read_resource`, `on_get_prompt`, `on_list_tools/resources/resource_templates/prompts`, `on_initialize`.
- `@mcp.tool/resource/prompt(..., auth=AuthCheck | list[AuthCheck])`; `FastMCP(auth=, middleware=, mask_error_details=, resource_security=)`; `mcp.http_app(path=, json_response=, allowed_origins=, host_origin_protection=)`; `@mcp.custom_route`.
- **JWTVerifier gaps:** no `exp` → accepted; list `aud` containing ours → accepted; `typ`, `sub`, `jti`, `iat` not required.
- **Component auth is skipped on STDIO** (`_current_transport == "stdio"`).
- **Sessions are bound to the authenticated principal** (another principal's token with an existing `Mcp-Session-Id` → 404).
- PRM document lives at `/.well-known/oauth-protected-resource/<mcp path>`.
- The FastMCP 4 client uses `httpx2`. Contract tests use raw JSON-RPC over `httpx` instead, for exact header and session control.

## Phase 5 implementation notes
- **Custom `TokenVerifier`:** subclass `fastmcp.server.auth.TokenVerifier`, call `super().__init__(base_url=...)`, implement `async verify_token(token) -> AccessToken | None` (None → HTTP 401 `invalid_token`). Wrap it in `RemoteAuthProvider(token_verifier=..., authorization_servers=[...], base_url=<MCP origin>)` for PRM and challenges. `verify_token` runs on **every** HTTP request.
- **Subclassing `AccessToken`** (pydantic) works. `get_access_token()` returns our subclass unchanged (`isinstance` check), so extra typed fields (our `principal`, `Field(exclude=True)`) reach middleware and tools.
- **Middleware order:** the `FastMCP(middleware=[...])` list runs outermost first. `on_request` wraps every JSON-RPC request; `on_call_tool` / `on_read_resource` / `on_get_prompt` are the component hooks.
- **Lifespan:** `FastMCP(lifespan=asynccontextmanager(fn(server)))` runs under uvicorn's lifespan of `http_app()`. Used for startup checks (policy completeness, catalogue drift) and engine disposal.
- **Errors:** raise `ToolError` / `ResourceError` / `PromptError` with a safe message. `mask_error_details=True` hides unexpected exceptions.
- **Starlette form parsing** (`Form(...)`) needs `python-multipart` (now an explicit dependency).
- **Docker:** `uv sync --frozen --no-dev --no-install-project` for the runtime stage; dev-only tools in a separate stage.

## Phase 6 findings (FastMCP 4.2.10)
- **Tool exceptions reach middleware only as a masked `ToolError`.** The original exception type and message are lost before `on_call_tool` sees them, so domain errors must be translated **inside the tool function**. `secured_tool()` wraps every tool and raises `ToolError("code: message (request_id=…)")`. A `ToolError` message is delivered even with `mask_error_details=True`; anything else is masked. Pinned by `test_tool_exceptions_reach_middleware_as_masked_tool_error`.
- **Wrapping tools with `functools.wraps` is safe:** FastMCP follows `__wrapped__`, so the generated input schema (UUID formats, `Field` bounds, descriptions) is unchanged, even with `from __future__ import annotations`.
- **`mcp.local_provider.list_tools()`** returns ALL registered tools with their `.auth` checks (unfiltered). `mcp.list_tools()` filters by the *current request's* token, so outside a request (startup) it hides every auth-gated tool. The startup coverage check therefore uses `local_provider`. `_RequireScopes.required_scopes` exposes a gate's scopes.
- **Keyword-only tool parameters** (`*`) are supported. **List return types** are delivered as `structuredContent = {"result": [...]}`, with the output schema wrapped accordingly.
- **The tool gate (L2) evaluates TOKEN scopes.** An over-scoped token (only possible with an AS bug) passes L2 and is then stopped by the service's L3 check on effective permissions (DB ∩ token). Test tokens must be realistic (role permissions), or discovery tests are meaningless.

## Phase 7 findings
- **FastMCP union return types** (`EmployeeSelfView | EmployeeHRView | EmployeeAdminView`) are delivered like list returns: `structuredContent = {"result": {...}}` with `_meta.fastmcp.wrap_result = true`. Clients and tests unwrap `result`.
- **import-linter `forbidden` contracts** count INDIRECT imports by default (tool → service → repository would violate). R-02 forbids only direct imports: `allow_indirect_imports = true`.
- **FORCE RLS binds the table owner**, so test setup and inspection use an explicit superuser engine (`setup_engine`). Owner-role code paths (seed, create_admin, migration helper) set the tenant context per organization and are tested as the owner.
- **RLS policy subqueries are themselves subject to RLS:** `user_roles` uses `USING (EXISTS (SELECT 1 FROM users u WHERE u.id = user_roles.user_id))`, which inherits the `users` tenant policy, so role assignments in other tenants are invisible without an `org_id` column.
- **Recursive CTEs** (manager-cycle check) cannot be composed with `apply_scope`. The org filter is bound explicitly, the operation requires ORG scope, and RLS backs it up.
- **A custom GUC reads `''` after a transaction-local `set_config` ends.** Policies use `NULLIF(...)` (Phase 2); the migration helper resets to `''` explicitly.

## Phase 8 findings (FastMCP 4.2.10)
- **Resources and prompts mask exceptions like tools:** `ResourceError`/`PromptError` messages reach the client; any other exception becomes "Error reading resource …" / "Error rendering prompt …". `secured_resource()`/`secured_prompt()` translate domain errors at the boundary. Pinned by `test_resource_and_prompt_errors_mask_all_but_coded_errors`.
- **Unfiltered listing for the startup check:** `local_provider.list_resources()` (keyed by `str(r.uri)`), `.list_resource_templates()` (`.uri_template`), `.list_prompts()` (`.name`); each component exposes `.auth`.
- **Built-in `resource_security`** rejects encoded traversal (`..%2F`), multi-segment parameters and empty parameters as "Resource not found: '<uri>'" before the handler runs. Template parameters arrive as `str`, so the handler validates UUIDs itself (→ `invalid_argument`).
- **A component-gate denial on a resource** looks like a missing resource (`Resource not found: '<uri>'`, no request id). A domain `not_found` carries `not_found: … (request_id=…)`. Both are non-disclosing; tests distinguish them only to prove which layer decided.
- **Logging:** FastMCP logs a `ResourceError` raised for an EXPECTED denial at ERROR level *with a rich traceback* (`server.read_resource`); tools log one line without a traceback. The client response is correct and the log contains no secrets, but this is noise. **Phase 9 item:** tune FastMCP logging so expected denials are not logged as errors.
- **Prompt arguments** accept `Literal[...]` and pydantic `Field` bounds; invalid values are rejected before the prompt function runs.

## Phase 9 findings
- **FastMCP 4.2.10 `FastMCPError(log_level=...)`:** the level FastMCP uses when logging a component error. Resource errors are logged with `exc_info=True` (`server.py`, read_resource), tool errors without. Coded domain refusals are now raised with `log_level=logging.INFO`, and the redaction hook drops `exc_info` from FastMCP records below WARNING. Expected denials no longer produce ERROR lines with tracebacks (Phase 8 finding closed; Docker: 0 tracebacks).
- **FastMCP `http_app(middleware=...)` runs INSIDE its own Host/Origin guard and auth middleware**, so it never sees their 421/403/401 responses. Middleware that must observe them (transport audit, security headers, body cap) is added with `Starlette.add_middleware` on the returned app, which inserts it outermost.
- **FastMCP Host/Origin guard (`host_origin_protection=True`):** strict Host check against `allowed_hosts` + loopback + the bound address (421); Origin checked only when present (403); same-origin requests still pass when `allowed_origins` is set. Ports are ignored in Host matching.
- **SQLAlchemy 2.1 implicit `RETURNING` vs RLS:** a single-row ORM/Core INSERT adds `RETURNING id`; PostgreSQL then also applies the table's SELECT policy to the new row. `audit_logs` rows with `org_id NULL` (pre-auth) can never pass `audit_select`, so the insert failed with "new row violates row-level security policy". Fixed with `implicit_returning=False` on `AuditLog` (writers never need the id), not by loosening any policy.
- **Python `logging`:** `extra` fields are attached in `Logger.makeRecord` AFTER the LogRecord factory runs, so a record factory cannot redact them. Redaction hooks `Logger.makeRecord` instead.
- **uvicorn's `AccessFormatter` unpacks `record.args`** (5-tuple). Collapsing args into the message breaks every access line ("Logging error", found in the Docker run). Access records keep their tuple; only the path loses its query string.
- **FastAPI 0.168 nested routers:** `scope["route"].path` is the path relative to the innermost router (`/auth/login`). The API audit action is rebuilt from `scope["path"]` with path-parameter values replaced by their names (`api.PUT /api/v1/admin/users/{user_id}/roles/{role}`).
- **httpx `ASGITransport`** runs the ASGI app to completion before returning, so the API audit row (written after the response is sent) exists when the test client returns; over real HTTP (uvicorn) tests poll briefly.

