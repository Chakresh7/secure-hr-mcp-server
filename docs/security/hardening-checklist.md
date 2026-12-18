# Hardening Checklist

Every row of the Phase 9 plan's checklist, with its status and the evidence. ✔ = implemented and verified; ◐ = accepted with a documented rationale (never a weakened requirement). Last verified: 2026-12-18 (full suite 711 passed; Docker stack in `ENVIRONMENT=staging`).

| Area | Measure | Status | Evidence |
|------|---------|--------|----------|
| **Rate limiting** | API login 5/min per IP+user, 20/min per IP; refresh/token 60/min per IP | ✔ | `tests/api/test_login.py::test_login_rate_limit_per_ip_and_username` |
| | MCP per principal: 60/min (tools, resources, prompts), mutations 10/min, `get_audit_logs` 5/min; `rate_limited` + `retry_after`; audited as `denied` | ✔ | `tests/unit/test_hardening.py::test_rate_limit_61st_call_is_refused_and_principals_are_isolated`, `::test_mutation_and_audit_query_budgets_are_stricter`, `tests/security/test_audit.py::test_audit_query_rate_limit_is_enforced_and_audited` |
| | `/api/v1/admin/audit-logs` 5/min per principal | ✔ | `app/api/routes/admin_audit.py` |
| | `RateLimiter` interface, backend-agnostic contract tests (reusable for FR-SCALE-1) | ✔ | `tests/unit/test_rate_limiter_contract.py` |
| | **R-03 startup guard:** production-like + `memory` + (`WEB_CONCURRENCY>1` or `EXPECTED_REPLICAS>1`) → refuses to start; `redis` reserved, rejected | ✔ | `test_hardening.py::test_r03_*`, `::test_redis_backend_is_reserved_not_silently_ignored`; verified in the built image (phase-09 report) |
| **CORS** | API: explicit allow-list, `*` rejected, `allow_credentials=False` | ✔ | `test_audit.py::test_cors_allows_only_listed_origins`, `tests/unit/test_security_primitives.py::test_wildcard_cors_rejected` |
| | MCP: no browser CORS; Origin absent → allowed, foreign → 403 (audited); strict Host check → 421 (audited) | ✔ | `test_audit.py::test_foreign_origin_is_refused_and_audited`, `::test_unknown_host_is_refused_and_audited` |
| **Security headers** | `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` (default), `X-Frame-Options: DENY` on API and MCP | ✔ | `test_audit.py::test_api_security_headers`, `::test_mcp_responses_carry_security_headers` |
| | HSTS when the public URL is https | ✔ | `test_audit.py::test_hsts_when_served_over_https` |
| | CSP on HTML (OAuth login/consent; pages set their own stricter `form-action`) | ✔ | `test_audit.py::test_api_security_headers`, `tests/api/test_oauth.py::test_login_page_is_hardened` |
| **Error responses** | No stack traces/SQL; stable code + safe message + `request_id`; traceback logged server-side; uniform auth failures | ✔ | `test_audit.py::test_internal_error_is_generic_logged_and_audited`, `tests/mcp/test_fastmcp_contract.py` |
| | `debug=False` outside dev; OpenAPI/docs only in dev | ✔ | `app/main.py` (FastAPI default `debug=False`; `openapi_url=None` outside dev) |
| | Expected MCP refusals logged at INFO without a traceback (Phase 8 carry-over) | ✔ | `test_hardening.py::test_expected_fastmcp_refusals_lose_their_traceback`; Docker: 0 tracebacks |
| **Redaction** | JWTs, Bearer/Basic credentials, `hrt_`/`hrc_` tokens, `password=`-style pairs, sensitive `extra` keys; applied at record creation for every logger | ✔ | `test_hardening.py::test_redact_masks_secrets`, `::test_log_records_are_redacted_for_every_handler` |
| | Access logs: query strings removed (uvicorn formatter still works) | ✔ | same test (formats with uvicorn's `AccessFormatter`); Docker: OAuth lines without query |
| | Session-wide scans: no secret in any log record or audit row written by the whole suite | ✔ | `tests/conftest.py` (logs), `tests/support/app_fixtures.py` (audit rows), self-test `test_hardening.py::test_leak_scanners_detect_each_secret_shape` |
| | structlog | ◐ | Implemented with stdlib `logging` (no new dependency); JSON lines via `LOG_JSON=true`. Same guarantees. |
| **SQL injection** | Parameterized only; AST scan bans interpolated SQL text in runtime code | ✔ | `tests/security/test_source_scans.py::test_sql_text_is_never_built_by_interpolation` (+ scanner self-test) |
| | Migrations exempt: DDL identifiers from module constants cannot be bound parameters | ◐ | Rationale in `test_source_scans.py`; no input reaches migrations |
| | Sort/filter fields from enum allow-lists | ✔ | Tool/route signatures (`Literal`, enums); `strict_input_validation=True` |
| **Input limits** | Body caps (API 64 KiB, MCP 256 KiB), announced and streamed | ✔ | `test_audit.py::test_api_body_limit_announced_and_streamed`, `::test_oversized_mcp_body_is_refused` |
| | `max_length` on strings, page caps (≤ 500), date-range caps (audit ≤ 31 days) | ✔ | `tests/mcp/test_tools.py`, `test_audit.py::test_admin_audit_endpoint_is_org_scoped_and_bounded` |
| | `statement_timeout=5s` for `hr_app` | ✔ | `tests/integration/test_db_security.py::test_runtime_role_has_a_statement_timeout` |
| **Prompt injection** | No identity arguments; server-side enforcement | ✔ | `tests/security/test_access_matrix.py` |
| | User free text returned as `{"untrusted_text": …}`, ≤ 1000 chars; server instructions say it is data | ✔ | `test_audit.py::test_mutation_writes_intent_then_outcome_and_never_free_text`; `domain/dto/views.py::UntrustedText` |
| | Prompt data blocks escaped | ✔ | `tests/mcp/test_resources_prompts.py::test_leave_policy_prompt_escapes_user_text` |
| **Secrets** | Validators: key lengths, https outside dev, argon2 minimums, distinct DB roles; API refuses to start without `OAUTH_REQUEST_KEY`/`AUDIT_HMAC_KEY` (MCP and migrations never receive them) | ✔ | `tests/unit/test_security_primitives.py`, `test_hardening.py::test_api_refuses_to_start_without_its_secrets_in_production`, `::test_mcp_and_migrations_need_no_authorization_server_secrets` |
| | `detect-secrets` pre-commit + CI against an audited baseline | ✔ | `.pre-commit-config.yaml`, `.secrets.baseline`, `.github/workflows/ci.yml` |
| | Images run as non-root, contain no `.env` | ✔ | `Dockerfile` (`USER hr`, uid 10001), `.dockerignore` |
| **Dependencies** | `pip-audit` in CI on the hashed lock; `uv.lock` committed | ✔ | `.github/workflows/ci.yml`; local run 2026-12-18: *No known vulnerabilities found* |
| | Base images pinned by digest (python, uv, postgres) | ✔ | `Dockerfile`, `docker-compose.yml` |
| | GitHub Actions pinned by commit SHA | ◐ | Pinned by major tag for v1; pin by SHA before enabling write-scoped workflows (CI token is `contents: read`) |
| **Token hygiene** | No token passthrough: AST scan (no `Authorization`, outbound headers allow-listed) | ✔ | `test_source_scans.py::test_mcp_server_never_sends_an_authorization_header` |
| | Key rotation | ✔ | Previous public keys accepted during rotation (`JWT_PREVIOUS_PUBLIC_KEY_FILES`); `tests/security/test_token_attacks.py::test_previous_key_still_verifies_after_rotation`. Runbook in Phase 10 docs. |
| **Least privilege** | DB grants re-verified (INSERT/SELECT on audit; column-level UPDATE; no BYPASSRLS) | ✔ | `tests/integration/test_db_security.py` |
| | MCP container: JWKS URL + DB URL only (no signing key, no OAuth/audit HMAC keys) | ✔ | `docker-compose.yml`; staging stack started this way |
| | Postgres not published to the host outside dev | ✔ | Port only in `docker-compose.override.yml` (dev); `docker compose -f docker-compose.yml config` publishes none |
| **Audit** | One row per MCP call / API call; own transaction; tenant GUC or NULL org | ✔ | `tests/security/test_audit.py` |
| | Mutations: `attempted` row first, fail closed | ✔ | `test_hardening.py::test_mutation_is_refused_when_its_intent_row_cannot_be_written` |
| | Pre-auth rejections audited with per-IP cap | ✔ | `test_audit.py::test_unauthenticated_mcp_requests_are_audited_without_the_token` |
| | Append-only for every role (trigger, migration 0009) | ✔ | `test_audit.py::test_audit_rows_are_append_only_even_for_a_superuser` |
| | Hash chain / partitioning | ◐ | Deferred (threat model T-AUD-3) |
| | Retention | ◐ | **Proposed default: 400 days, to be confirmed by the data-protection owner** (not enforced in code). Purge is an operator procedure: as the owner, `ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_append_only`, delete rows older than the cut-off in one transaction, re-enable, and record the purge out of band. Partition-based retention when volumes justify it. |
| | SIEM shipping | ◐ | Out of scope (plan). Integration point: JSON logs (`LOG_JSON=true`) or a read-only replica of `audit_logs`. |
