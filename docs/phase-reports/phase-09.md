# Phase 09 Report: Audit Logging & Security Hardening

**Status:** Complete. Awaiting review.

## What was implemented

### Audit trail
- **Audit context and writer** (`domain/audit.py`, `domain/services/audit_writer.py`).
  - A request-scoped `AuditContext` collects every policy decision made during the request: L2 gate, L3 rules, record-level and `not_in_scope` decisions, all through one engine listener.
  - It also collects identity, the error code and reason, and allow-listed metadata.
  - `AuditWriter` writes in **its own transaction, committed immediately**, under the principal's tenant GUC, or with `org_id NULL` for pre-auth events. Denied and failed requests are recorded although their business transaction rolls back.
- **MCP audit middleware** (`mcp_server/middleware/audit.py`). It is the outermost FastMCP middleware, so rows are written after the request transaction commits or rolls back.
  - One row per `tools/call`, `resources/read` and `prompts/get`.
  - **Mutating tools write an `attempted` row first and do not run if it cannot be written (fail closed).** Final rows are fail-open with a CRITICAL log.
  - Actions follow the plan's naming: `mcp.tool.<name>`, `mcp.resource.read`, `mcp.prompt.<name>`.
- **Transport-level audit** (`mcp_server/http_audit.py`). It sits outside FastMCP's guard and auth and records 401 (`missing_token`/`invalid_token`), 403 (`origin_rejected`), 413 and 421 (`host_rejected`) as `mcp.auth.rejected`. It is capped per IP so unauthenticated floods cannot fill the table.
- **API audit middleware** (`app/api/audit.py`). One row per `/api/*` call and per OAuth POST.
  - The action is the route template (`api.PUT /api/v1/admin/users/{user_id}/roles/{role}`), never raw IDs.
  - Exception handlers and the OAuth error path record the code and internal reason.
  - The auth service attributes logins, including **failed** ones against a known account, plus refreshes, reuse detection (`denied`/`reuse_detected`) and code exchanges to the account.
  - A failed login name is stored only as an **HMAC fingerprint** (`AUDIT_HMAC_KEY`).
- **Metadata allow-list:** IDs, enums and dates keep their values; everything else, including leave reasons, prompt questions and passwords, becomes `[redacted]`. Rows also carry the decision trail.
- **Migration 0009:** the `attempted` outcome, and an **append-only trigger** that blocks UPDATE and DELETE for every role, the owner and superusers included.
- **Audit query:** new `GET /api/v1/admin/audit-logs` (`audit:read`, org-scoped, window ≤ 31 days, ≤ 500 rows, 5/min), sharing the service of the `get_audit_logs` tool. Both are self-audited.

### Hardening
- **Rate limits** (`mcp_server/middleware/rate_limit.py`): per principal, 60/min for tools, resources and prompts; mutations 10/min; `get_audit_logs` 5/min. Refusals return `rate_limited: … retry_after=N` and are audited as `denied`.
- **R-03 startup guard:** `RATE_LIMIT_BACKEND=memory|redis` (`redis` is reserved and rejected). In staging and production the services refuse to start with `WEB_CONCURRENCY>1` or `EXPECTED_REPLICAS>1`.
- **MCP Host/Origin protection:** strict Host check (public resource host + loopback + `MCP_ALLOWED_HOSTS`) → 421. A foreign `Origin` → 403; a missing `Origin` passes.
- **Body caps:** API 64 KiB, MCP 256 KiB, for both announced and streamed bodies → 413 (`core/asgi.py`).
- **Security headers on both servers:** `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, `no-store` by default, CSP on HTML, HSTS when served over https.
- **Logging** (`core/logging.py`):
  - Redaction runs when a record is made, so it covers every logger including uvicorn and FastMCP: JWTs, Bearer/Basic credentials, `hrt_`/`hrc_` tokens, `password=`-style pairs and sensitive `extra` keys.
  - Access lines lose their query strings, and JSON output is optional.
  - **Expected FastMCP refusals are logged at INFO without a traceback** (Phase 8 carry-over closed).
- **Prompt-injection resilience:** user free text on leave requests (`reason`, `decision_note`) is returned as `{"untrusted_text": …}`, capped at 1000 characters, and the server instructions say such content is data.
- **SQL:** the tenant `set_config` is now a literal. An AST scan bans interpolated SQL text in all runtime code.
- **Token hygiene:** an AST scan proves the MCP server sends no `Authorization` header; outbound headers are allow-listed.
- **Supply chain:**
  - `.github/workflows/ci.yml` runs ruff, format, mypy, import contracts, the full suite (Docker), `pip-audit` on the hashed lock, and `detect-secrets` against an audited baseline (`contents: read` token).
  - `.pre-commit-config.yaml` adds the same guards locally.
  - Base images are pinned by digest (python, uv 0.14.0, postgres).
- **Least privilege in Compose:** the database port is published only by `docker-compose.override.yml` (dev). The MCP container receives no OAuth or audit keys.
- **Docs:** [threat-model.md](../security/threat-model.md) (STRIDE, every row linked to a control and a test) and [hardening-checklist.md](../security/hardening-checklist.md) (every plan row ✔ or ◐ with a rationale).

## Files created / modified
- **New:**
  - Audit core: `domain/audit.py`, `domain/services/audit_writer.py`.
  - Shared hardening: `core/asgi.py`, `core/logging.py`.
  - API: `app/api/audit.py`, `app/api/routes/admin_audit.py`.
  - MCP: `mcp_server/http_audit.py`, `mcp_server/middleware/{audit,rate_limit}.py`.
  - Migration: `migrations/versions/0009_audit_attempted_append_only.py`.
  - Tests: `tests/security/{test_audit,test_source_scans}.py`, `tests/unit/{test_hardening,test_rate_limiter_contract}.py`, `tests/support/leak_scan.py`.
  - Tooling and docs: `.github/workflows/ci.yml`, `.pre-commit-config.yaml`, `.secrets.baseline`, `docker-compose.override.yml`, `docs/security/{threat-model,hardening-checklist}.md`.
- **Modified:**
  - `core/config.py`, `database/{session.py,models/audit.py,models/enums.py}`.
  - `domain/dto/views.py`, `domain/services/hr_services.py`.
  - `app/{main.py,services.py}`, `app/api/{errors.py,middleware.py,dependencies/core.py,routes/auth.py,routes/oauth.py}`, `app/auth/{service.py,oauth.py}`.
  - `mcp_server/{server.py,policies/registry.py,middleware/request_context.py,middleware/tool_gate.py,tools/hr.py}`.
  - `Dockerfile`, `docker-compose.yml`, `.env.example`, `README.md`, `docs/security/risk-register.md`, `docs/framework-notes.md`.
  - Tests: `tests/{conftest.py,support/app_fixtures.py,security/access_matrix.py,mcp/test_tools.py,unit/test_security_primitives.py,unit/test_tool_registry.py,integration/test_db_security.py}`.

## Architectural decisions
| Decision | Reason |
|----------|--------|
| **One row per request, built from published decisions** (not one row per decision) | Uniform coverage without code in each tool. The row still says which rule refused and on which record (`resource_id` from the decision target). The full trail is in `metadata.decisions`. |
| **Audit middleware is outermost** (before the request transaction) | A row never claims `allowed` for a change whose commit failed; rate-limit refusals are audited too. |
| **Fail closed only for MCP mutations** | An LLM drives MCP mutations, so missing intent evidence must block them. Reads stay available when the audit store is degraded (CRITICAL log). API mutations are audited after commit (threat model T-AUD-4). |
| **`implicit_returning=False` on `AuditLog`** | SQLAlchemy's implicit `RETURNING` made PostgreSQL apply the SELECT policy to pre-auth rows, which can never pass it. The fix is on the ORM side; the RLS policies are unchanged. |
| **The API checks its secrets at startup, not the shared settings model** | Required-in-production checks for `OAUTH_REQUEST_KEY`/`AUDIT_HMAC_KEY` in the model forced every process (MCP, migrations) to receive them. Now only the authorization server needs them (least privilege) and still fails fast. Length checks stay in the model. |
| **R-03 guard covers staging too** | Stricter than the plan ("production"): staging should behave like production. |
| **Hash chain and partitioning deferred** (no `0009_partitioning`) | Trigger + grants block every application and owner path. External WORM/SIEM export is the stronger future control (threat model T-AUD-3). |
| **stdlib `logging` instead of structlog** | Same guarantees (redaction at record creation, JSON lines) without a new dependency. |
| **`untrusted_text` wrapping only on user-authored free text** | Names, codes and enums are structured fields; wrapping them would add noise without reducing risk. |

## Tests executed
- `uv run pytest` (full suite; live AS + MCP over HTTP; PostgreSQL 16 with FORCE RLS), `ruff check`, `ruff format --check`, `mypy` (strict, 109 files), `lint-imports` (4 contracts).
- `pip-audit` on the hashed lock (`uv export`): **No known vulnerabilities found**. `detect-secrets-hook` over all tracked and new files against the audited baseline: clean.
- **Docker end to end, in `ENVIRONMENT=staging`:** throwaway keys → build → migrate to 0009 → seed → OAuth login for Alice, Harry and Ada → audit, guard, rate-limit and injection checks → log scan → R-03 guard in the image → teardown (stack, volume, keys and env file removed).

## Test results
- **711 passed, 0 failed** (507 security-marked; 639 before Phase 9). Coverage **94%**. Access matrix **153/153**, contract suite **24/24**.
- **Session-wide scans:** no JWT, refresh token, code, Bearer credential, private key or test password in any log record or any audit row written by the whole suite.
- **Plan test table:**
  - Expected rows per call: allowed, gate-denied (`missing_scope:*`), cross-tenant (`not_found` to the client, `denied` in audit), error (`invalid_argument`), resource, prompt. ✔
  - Denied mutation → business rollback (leave still `pending`), `attempted` + `denied` rows persist. ✔
  - No secrets or free text in audit rows (marker, typed password and tokens are absent). ✔
  - `get_audit_logs`: admin sees only their own organization (another org's user → no rows); HR and employee → 403 on the API, unknown tool on MCP; window > 31 days → `invalid_argument`. ✔
  - Append-only: `hr_app` (Phase 2 test) **and** a superuser are blocked. ✔
  - Rate limiting: the 61st call is refused; user B is unaffected by user A; mutations and audit queries have stricter budgets; live 6th audit query refused and audited. ✔
  - R-03 guard: production + `memory` + 2 replicas or 4 workers → refused; dev/test → starts; `redis` rejected. Limiter contract suite runs per backend. ✔
  - CORS: no ACAO for a disallowed origin (simple and preflight); MCP bad Origin → 403. ✔
  - Headers on API, OAuth pages and MCP; HSTS on https. ✔
  - Error hygiene: a forced exception returns a generic body with `request_id`; the traceback is in the logs; the audit row says `error`/`unhandled_exception`. ✔
  - Log redaction, including through uvicorn's own access formatter. ✔
  - Hash-chain verification: n/a (deferred).
- **Docker (staging):**
  - Alice's trail as seen by Ada: OAuth authorize → token → `whoami` → `list_employees` **denied** (`missing_scope:employee:read_all`) → `submit_leave_request` **attempted** → **allowed**.
  - The injected reason reached the client as `{"untrusted_text": …}` and is absent from the audit query.
  - No token → 401; foreign Origin → 403; rebinding Host → 421, all recorded as `mcp.auth.rejected` with `org_id NULL`.
  - Ada's 6th audit query in a minute → `rate_limited`.
  - Container logs: **0 tracebacks, 0 logging errors, 0 token shapes**; OAuth access lines without query strings.
  - `EXPECTED_REPLICAS=2` → settings refuse to load (R-03); `=1` → loads.

## Defects found and fixed during the phase
1. **Pre-existing since Phase 5: the staging/production Compose stack could not start.** The settings model required `OAUTH_REQUEST_KEY` in every process, but Compose correctly gives it only to the API, so `migrate` and `mcp` failed validation. Earlier Docker runs used `dev`. Fixed by checking at API startup (decision above), with tests for both sides.
2. **Pre-auth audit rows were never written** (implicit `RETURNING` vs the SELECT policy). Caught by the new integration tests; fixed on the ORM side.
3. **`extra` fields escaped redaction** (they are attached after the record factory runs). Caught by a unit test; redaction moved to `Logger.makeRecord`.
4. **Every uvicorn access line raised a logging error** in Docker (the formatter needs `record.args`). Fixed, and the unit test now formats with uvicorn's real `AccessFormatter`.

## Remaining issues / deviations
1. **Retention period:** a 400-day default is *proposed* in the checklist and not enforced. It needs a decision from the data-protection owner.
2. **GitHub Actions pinned by major tag, not SHA** (◐ in the checklist). CI has not yet run on GitHub: no remote is configured. Every CI step was run locally.
3. Hash chain, partitioning and SIEM export deferred (documented). API mutations are audited fail-open (T-AUD-4).
4. Proxy headers are not trusted. Client IPs behind a proxy need a trusted-proxy list (Phase 10 deployment guide).
5. **Behaviour changes for clients:** leave `reason`/`decision_note` are now objects (`{"untrusted_text": …}`). Outside dev/test the API now requires `AUDIT_HMAC_KEY`.
6. Phase 9 is **not committed yet**.

## Next phase
**Phase 10: Comprehensive testing & documentation.**
- Consolidate the suites into one CI-enforced proof that unauthorized requests cannot retrieve protected records.
- Final README: architecture, flows, setup, role-based scenario walkthroughs.
- Phase 9 hand-offs: trusted-proxy configuration, the key rotation runbook, the retention decision, and a first green CI run on GitHub.
