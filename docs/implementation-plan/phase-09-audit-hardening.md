# Phase 9: Audit Logging & Security Hardening

## Objective
Make every security-relevant event attributable and queryable. Close the remaining items in project.md §9: rate limiting, CORS, secure headers, error hygiene, redaction, and prompt-injection resilience. Then run a structured self-assessment against the threat model.

## Prerequisites
Phase 8 approved.

## Scope
**In:** audit service + MCP and API audit middleware, audit query hardening (tool + API), redaction pipeline, rate limiting (MCP + API), CORS, security headers, error-response review, DB statement timeouts, dependency and secret scanning, a hardening checklist.
**Out:** SIEM shipping (documented as an integration point).

## Audit design
| Decision | Rationale |
|----------|-----------|
| **Audit writes use a *separate* session/transaction** from the business transaction (an independent `AsyncSession`, committed immediately) | Denied and failed operations roll back business work but **must** still be audited. |
| **The audit session sets the same tenant GUC** as the business session (from the principal), or `NULL` for pre-auth events. RLS insert policy per Phase 7 | Otherwise the RLS `WITH CHECK` rejects the audit insert, or worse, someone "fixes" it with BYPASSRLS. |
| **L0 failures (401 at transport) never reach the MCP middleware.** They are recorded by an ASGI-level middleware wrapping the MCP app (`action=mcp.auth.rejected`, reason class only, never the token) with a per-IP sampling cap | Forged-token probing must be visible without allowing audit-table flooding. |
| **Write ordering:** the outcome record is written after the operation completes or fails. For mutations, insert `attempted` before execution and `completed`/`failed` after (pairs linked by `request_id`) | A crash mid-mutation still leaves evidence. |
| **Middleware-driven:** the MCP middleware wraps `call_tool`, `read_resource` and `get_prompt`. The FastAPI middleware wraps the admin and auth routes. Services add record-level context (`resource_type`, `resource_id`, deny reason) through a request-scoped `AuditContext` | Uniform coverage without boilerplate in each tool. Still precise about the resource accessed. |
| **Record fields:** `org_id, user_id, client_id, action (e.g. mcp.tool.get_employee), resource_type, resource_id, outcome (allowed/denied/error), reason, timestamp, request_id, client_ip, user_agent (truncated), metadata (allow-listed keys)` | Matches project.md §10. |
| **Metadata allow-list, not deny-list.** Tool args are recorded only as their **keys** plus specific safe values (IDs, enums, dates). Free text (leave reason, notes) is never logged | "Never log … unnecessary sensitive employee data." An allow-list fails safe as tools evolve. |
| **Auth events:** login success/failure (username hashed with HMAC on failure to avoid logging typo'd passwords pasted into the username field), refresh, reuse detected, logout, role change, user disable | Full identity lifecycle trail. |
| **Tamper evidence (optional, recommended):** hash chain column `prev_hash`/`row_hash` per org | Cheap integrity check. A verification script lives in `scripts/`. |
| **Retention:** monthly partitioning on `timestamp` (declarative partitioning) if row counts justify it. Otherwise a BRIN index. Document a retention policy | Scales with volume. Partition drop = cheap retention. |
| **`get_audit_logs` tool:** `audit:read`, org-scoped (RLS + filter), filters (user, action, outcome, time window ≤ 31 days), limit ≤ 500, keyset pagination. Its own invocation is also audited | Admin-only, bounded, self-auditing. |

## Hardening checklist (each item has a test or a documented verification)
| Area | Measure |
|------|---------|
| Rate limiting | API login 5/min per IP+user. MCP per-principal token bucket (e.g. 60 calls/min, 10/min for mutations, 5/min for `get_audit_logs`) in middleware. `rate_limited` error with `retry_after`. In-process store (ADR-08, **R-03**) behind a `RateLimiter` interface with `RATE_LIMIT_BACKEND=memory` (`redis` is reserved for FR-SCALE-1). **Startup guard:** refuse to start when `ENVIRONMENT=production`, backend is `memory`, and `WEB_CONCURRENCY>1` or `EXPECTED_REPLICAS>1`. The README documents that this deployment is not suitable for multi-replica production. |
| CORS | API: explicit origin allow-list from settings. Credentials only when cookie mode is on. MCP: no browser CORS by default. Validate the `Origin` header on the streamable HTTP endpoint (MCP spec DNS-rebinding guidance): **absent** `Origin` (non-browser clients) is allowed, and a **present** but non-allow-listed `Origin` → 403. |
| Security headers | `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on auth responses, CSP on the OAuth login/consent pages, `X-Frame-Options: DENY` (clickjacking on consent). |
| Error responses | Global handlers: no stack traces, SQL or internal IDs. Uniform messages for auth failures. `request_id` is always returned. `debug=False` is enforced outside dev. |
| Redaction | structlog processor removes keys matching `password|token|secret|authorization|cookie|refresh` (case-insensitive, nested) and masks JWT-shaped strings by regex. Uvicorn access log has the query string removed for `/oauth/*`. |
| SQL injection | ORM/Core parameterized only. A grep/ruff rule bans `text()` with f-strings. Sort and filter fields come from enum allow-lists, never raw column names from input. |
| Input limits | Request body max size, string `max_length`, page caps, date range caps. Postgres `statement_timeout=5s` for `hr_app`. |
| Prompt injection | Re-verified: no identity args, server-side enforcement. Free-text fields returned to the LLM are wrapped in a structured field (`"untrusted_text": ...`) and length-capped. Tool descriptions state that record content is data. |
| Secrets | Settings validators reject default or weak `JWT` keys and short DB passwords outside dev. `detect-secrets` pre-commit. Docker images run as non-root and contain no `.env`. |
| Dependencies | `pip-audit` in CI. `uv lock` committed. Base image pinned by digest. |
| Token hygiene | No token passthrough (grep test: the MCP server never sends an `Authorization` header downstream). Key rotation runbook. |
| Least privilege | DB grants re-verified. The MCP container gets only the JWKS URL and DB URL (no signing key). Compose network: Postgres is not published to the host outside dev. |

## Tasks
1. `domain/services/audit_service.py` (+ `AuditContext` ContextVar, allow-list serializer, optional hash chain).
2. `mcp_server/middleware/audit.py`, `app/api/middleware/audit.py`. Instrument auth events in `AuthService`.
3. Harden `get_audit_logs` and `/admin/audit-logs`.
4. `core/logging.py` redaction processor. Configure uvicorn logging.
5. `mcp_server/middleware/rate_limit.py`. Tighten slowapi limits on the API.
6. Security headers middleware. CORS config. Origin validation for MCP.
7. Migration `0008_audit_partitioning_or_hashchain` (per decision at review).
8. CI workflow: ruff, mypy, pytest (with Postgres service), pip-audit, detect-secrets.
9. Write `docs/security/threat-model.md` (STRIDE from Phase 1, updated with test references) and `docs/security/hardening-checklist.md` with ✔ and the evidence for each row.

## Tests
| Test | Expected |
|------|----------|
| Every tool call (allowed, denied, error) creates exactly the expected audit rows | Row count and outcome asserted for a sample of each tool. |
| Denied call → business rollback but audit row persists | Asserted. |
| Audit rows contain no secrets or free text | Scan all rows written during the full test session for token patterns, passwords, and leave-reason text. |
| `get_audit_logs` as HR or employee | Denied. As admin: only own org's rows. Window > 31 days → `invalid_argument`. |
| Audit append-only | UPDATE/DELETE as `hr_app` fails (from Phase 2, re-run). |
| Hash chain verification (if enabled) | A tampered row is detected by the script. |
| Rate limiting | The 61st call within a minute → `rate_limited`. Per-principal isolation (user A's flood does not limit user B). |
| R-03 startup guard | `production` + `memory` + `EXPECTED_REPLICAS=2` → startup fails with a clear error. `dev` → starts. |
| R-03 limiter contract | Backend-agnostic contract tests for the `RateLimiter` interface, reusable for a future Redis backend. |
| CORS | Disallowed origin gets no ACAO header. MCP request with a bad `Origin` → 403. |
| Headers | Present on API responses and the OAuth pages. |
| Error hygiene | A forced internal exception returns a generic body with `request_id`, and the logs contain the traceback. |
| Log redaction | Captured logs across the suite contain no JWTs, passwords or refresh tokens. |

## Acceptance criteria
- [ ] Hardening checklist 100% addressed (implemented or explicitly accepted with a rationale).
- [ ] Threat model rows each link to a test or control.
- [ ] CI pipeline green.

## Risks
- **Audit write amplification under load:** async batching is an option later. The audit write is one small INSERT per call, which is acceptable at this scale.
- **In-process rate limits do not survive restarts or scale out:** documented. Redis is added when replicas > 1 (ADR-08).
