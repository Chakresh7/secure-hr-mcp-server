# Security Risk Register

Maintained for the life of the project. Every change to a risk's status, conditions or controls is recorded in its history. **Accepted risks are bounded by their conditions. If a condition stops holding, the risk is no longer accepted.** No entry in this register may be used to weaken an existing security requirement.

| ID | Risk | Type | Status | Owner phase(s) | Approved |
|----|------|------|--------|----------------|----------|
| R-01 | Access tokens stay valid until expiry after a single-session logout | Accepted (conditional) | Accepted | 3, 4, 5 | 2026-12-17 |
| R-02 | RLS enforces tenant isolation only. Self-record ownership is enforced in the application (L3/L4) | Accepted (conditional) | Accepted | 7 | 2026-12-17 |
| R-03 | Rate limiting is in-process and single-instance | Accepted (conditional) | Accepted for v1 only. **Conditions 1, 2, 4 met in Phase 9; condition 3 (README) met** | 9 | 2026-12-17 |
| R-04 | FastMCP behaviour not yet verified against the installed version | **Mandatory gate (G5). Not an accepted risk** | **PASSED 2026-12-18** (G5.1–G5.4 match; G5.5 closed by approved revision R5-1) Blocks Phase 5 → 6 | 5 | 2026-12-17 |

---

## R-01: Access-token validity after logout

**Description.** Access tokens are stateless JWTs (API 15 min, MCP 10 min). A normal (single-session) logout revokes the refresh-token family but cannot recall an access token already issued. It remains usable until `exp`.

**Conditions of acceptance (all mandatory):**
1. API access TTL ≤ 15 min and MCP access TTL ≤ 10 min. Settings validators reject larger values outside `ENVIRONMENT=dev`.
2. Logout revokes the presented refresh-token family. A revoked refresh token can never mint a new access token.
3. **Logout-all, password change, user disable, deactivation, role assignment/revocation and any role→permission mapping change** bump `users.token_version` for every affected user. Every request (API and MCP) compares `ver` and `is_active` against the DB, so these events invalidate existing access tokens **immediately**.
4. The limitation is documented in README → "Known limitations" and in the API docs for `/auth/logout`.

**Controls.** `PrincipalLoader` per-request `ver`/`is_active` check (Phases 3–5). Refresh rotation + family revocation (Phase 3). `token_version` bump hooks in `RbacService`, `UserService`, `EmployeeService.deactivate`, and in migrations that alter `role_permissions` (Phase 4).

**Required tests:**
| Test | Phase |
|------|-------|
| After logout: RT → 401. Access token → still valid until `exp` (asserts the documented behaviour exactly) | 3 |
| After logout-all / password change / disable: the same access token → 401 on API **and** MCP | 3, 5 |
| After role revoke or assign: the same access token → 401 on API **and** MCP | 4, 5 |
| After a `role_permissions` change (migration helper): all holders' tokens → 401 | 4 |
| After `deactivate_employee`: the target's API and MCP tokens → 401, and RT families revoked | 7 |
| TTL validator rejects 60-min access tokens in non-dev settings | 3 |

**Phase 5 (2026-12-18):** MCP side verified. A `token_version` bump (logout-all / role change) and user disable reject the SAME MCP token on its next request, mid-session (`tests/mcp/test_mcp_auth.py::test_revocation_takes_effect_mid_session`, `test_disabled_user_and_inactive_client`).

**Test status (2026-12-18, Phase 3):** API-side tests implemented and passing: logout semantics, logout-all, password change, disable (user and admin-initiated), TTL validator. **Phase 4 (2026-12-18):** role assignment and revocation (old token → 401, refresh carries new permissions) and `role_permissions` mapping changes through `database/migration_helpers.py` (holders → 401, non-holders unaffected; works under forced RLS) are implemented and passing. MCP-side tests are due in Phase 5, deactivation in Phase 7. **Phase 7:** `deactivate_employee` → the target's API access token, refresh token and MCP token are all rejected (`tests/security/test_isolation.py::test_deactivation_cascades_to_api_and_mcp_sessions`).

**Phase 9 (2026-12-18):** logout, logout-all, refresh, refresh-reuse detection, role changes and disable are now audit events (API audit middleware; reuse is recorded as `denied`/`reuse_detected` against the account), so the R-01 window is observable after the fact (`tests/security/test_audit.py::test_successful_login_and_refresh_reuse_are_audited`, `::test_role_change_is_audited_with_its_target`).

**Revisit trigger.** A requirement for instant single-session revocation. Then add a `jti` denylist or per-session version.

---

## R-02: RLS tenant-only, ownership in the application

**Description.** PostgreSQL RLS isolates tenants (`org_id`). Whether an employee may see *only their own* records is enforced by the policy engine (L3) and scoped repositories (L4), not by RLS.

**Conditions of acceptance (all mandatory):**
1. **Centralized:** ownership and scope decisions are made only in `PolicyEngine.authorize_action` → `Grant(scope)`. Scope filters are applied only by `apply_scope()`.
2. **Mandatory:** every repository read/write method takes a required `scope` parameter (mypy-enforced, no default). Transport code (`mcp_server/tools|resources|prompts`, `app/api/routes`) **cannot import** `domain/repositories` or `database/` (import-linter contract, CI-blocking).
3. **No bypass:** every registered tool, resource, resource template, prompt and FastAPI route has a row in `tests/security/access_matrix.py`. A completeness test fails the build otherwise.
4. **Integration-tested** against real PostgreSQL over real transports (MCP streamable HTTP, httpx). No mocked policy engine or repository in `tests/security/`.

**Controls.** Phase 7 design. Import-linter contracts (Phase 2 skeleton, enforced from Phase 6). Access-matrix completeness test (moved forward from Phase 10 to Phase 7).

**Required tests:** Phase 7 matrix (self / same-org other / other-org × role × every component). Hypothesis self-scope invariant. Import-linter contract in CI. Completeness test. Mock-guard in `tests/security/conftest.py`.

**Status (2026-12-18, Phase 7): all four conditions met.**
1. Centralized: scopes come only from `PolicyEngine.authorize_action` (14 registered actions); filters only from `domain/repositories/scoping.py::apply_scope`.
2. Mandatory: every tenant-table repository function takes a keyword-only `scope` with no default. `tests/unit/test_record_rules.py::test_repository_functions_require_keyword_only_scope` enforces it, and mypy fails on any call without it. Import-linter contract *"R-02: transports never touch repositories or the database directly"* is kept.
3. No bypass: `tests/security/test_completeness.py` fails the build if any registered tool or authenticated route lacks an access-matrix row (18 tools, 14 routes covered).
4. Integration-tested: the 135-case access matrix runs over real MCP and API HTTP against real PostgreSQL with FORCE RLS. Exhaustive property checks cover 144 actor × target × permission combinations. The mock guard (`tests/support/guards.py`) fails any `security` test that patches the engine or a repository.

**Phase 9 (2026-12-18):** every ownership or scope refusal is now evidence in the audit trail. A request refused by the policy engine, the scoped repositories (`not_in_scope`) or a component gate is recorded as `denied` with the decision reason, even when the client sees `not_found` (`tests/security/test_audit.py::test_cross_tenant_read_is_not_found_to_client_but_denied_in_audit`). Conditions remain met: the mutating-tool flag is now also checked at registration.

**Revisit trigger.** Any finding where an ownership check was missed. Then evaluate self-scope RLS policies (`app.user_id` GUC is already set for this purpose).

---

## R-03: Single-instance in-process rate limiting

**Description.** Login and MCP rate limits are kept in process memory. With more than one replica or worker, each keeps its own counters, so the effective limit multiplies by the instance count, and counters reset on restart.

**Conditions of acceptance (all mandatory):**
1. v1 runs **one** API and **one** MCP process (uvicorn `workers=1`).
2. A setting `RATE_LIMIT_BACKEND=memory|redis` (only `memory` is implemented in v1). On startup, the service **refuses to start** if `RATE_LIMIT_BACKEND=memory` and either `WEB_CONCURRENCY > 1` or `EXPECTED_REPLICAS > 1` while `ENVIRONMENT=production`.
3. README → "Known limitations" and "Production checklist" state that the deployment is not suitable for multi-replica production without a distributed backend.
4. **Future requirement FR-SCALE-1** (backlog): distributed rate limiting (Redis or equivalent) behind the same interface, required before any multi-replica deployment (this is the ADR-08 trigger).

**Required tests (Phase 9):** limits enforced per principal/IP. Startup guard refuses `memory` + replicas>1 in production. Limiter interface is backend-agnostic (contract test runnable against a future Redis backend).

**Status (2026-12-18, Phase 9): all conditions met.**
1. One process each: `docker-compose.yml` runs one API and one MCP process and declares `WEB_CONCURRENCY=1`, `EXPECTED_REPLICAS=1`.
2. `RATE_LIMIT_BACKEND=memory|redis`. `redis` is rejected (not implemented, FR-SCALE-1), never silently ignored. The guard applies to `staging` and `production` (stricter than the plan's "production"): `tests/unit/test_hardening.py::test_r03_production_refuses_in_memory_limiter_with_several_processes`, `::test_r03_single_process_production_starts`, `::test_r03_guard_does_not_apply_outside_production`, `::test_redis_backend_is_reserved_not_silently_ignored`. Verified in the built image: `EXPECTED_REPLICAS=2` in staging fails at settings load.
3. README → "Known limitations" states it.
4. FR-SCALE-1 stays in the backlog. `tests/unit/test_rate_limiter_contract.py` is the contract a distributed backend must pass unchanged (add its factory to `BACKENDS`).

Limits in force: API login 5/min per IP+user and 20/min per IP; refresh/token 60/min per IP; MCP 60/min per principal, mutations 10/min, `get_audit_logs` 5/min (API audit endpoint likewise). Pre-auth audit rows are capped per IP with the same limiter.

---

## R-04: FastMCP behaviour verification, Gate G5

**This is a mandatory implementation gate, not an accepted risk.** Phase 6 may not start until G5 is **Passed**.

**Must be verified against the installed FastMCP version (recorded in `docs/framework-notes.md` with version, doc links and executable spike tests):**
| # | Behaviour | Approved architecture expects |
|---|-----------|-------------------------------|
| G5.1 | Authentication ordering | Token verified (L0) before any handler. Component auth (L2) outcome observable by our audit middleware (or a documented equivalent hook) |
| G5.2 | Tool discovery filtering | Components failing `require_scopes` are hidden from `tools/list`, **and** direct invocation is denied |
| G5.3 | Resource & template authorization | Component auth applies to static resources, resource templates and prompts. Template params are delivered as untrusted strings to our handler |
| G5.4 | Per-request identity propagation | `get_access_token()` returns the token of the *current* HTTP request on every JSON-RPC call within one MCP session. Nothing is cached on the session |
| G5.5 | JWT verifier | ES256 + JWKS `kid` selection. `iss` and `aud` enforced. Missing `aud` rejected |

**Rule.** If any item differs from the approved architecture: **stop**, record the difference, revise the affected plan files (and this register), get approval, then continue. Workarounds that weaken a control are not allowed.

**Required tests.** The spike tests become permanent regression tests in `tests/mcp/test_fastmcp_contract.py`, so a FastMCP upgrade that changes any behaviour fails CI.

**Status history.**
- 2026-12-17: Open (gate defined).
- 2026-12-18 (Phase 5): **Gate passed.** `HrTokenVerifier` implemented. The G5.5 gaps (no `exp`, multi-audience, wrong `typ`, missing `sub`/`jti`) plus missing `client_id`/`scope` all return 401 over live HTTP (`tests/mcp/test_mcp_auth.py`). Contract tests remain as upgrade regression tests.
- 2026-12-18 (Phase 5): G5 executed (22 contract tests). G5.1–G5.4 match (G5.4 stronger: sessions are bound to the principal). **G5.5 differs:** FastMCP `JWTVerifier` accepts tokens without `exp`, multi-audience tokens, and ignores `typ`/`sub`/`jti`. Implementation stopped; revision R5-1 (own `TokenVerifier` using the shared strict validation) proposed in `docs/security/g5-verification.md`.
- 2026-12-18: Phase 2 locked **fastmcp 4.2.10** (mcp SDK 2.3.0). The Phase 5 plan's API names were written against 2.x/3.x and are now explicitly unverified. G5 must check them against 4.2.10 (see `docs/framework-notes.md`).
