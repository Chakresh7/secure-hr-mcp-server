# Phase 06 Report: MCP Tools & Tool-Level Authorization

**Status:** Complete. Awaiting review.

## What was implemented
- **The 17 planned tools plus `whoami`** (kept as an authenticated-only diagnostic), as thin adapters over domain services:
  - employees: `get_my_profile`, `get_employee`, `list_employees`, `create_employee`, `update_employee`, `deactivate_employee`
  - attendance: `get_my_attendance`, `get_employee_attendance`
  - leave: `get_my_leaves`, `submit_leave_request`, `get_all_leave_requests`, `approve_leave_request`, `reject_leave_request`
  - departments: `list_departments`, `get_department_employees`
  - admin: `get_audit_logs`, `get_user_permissions`
- **Tool policy registry** (`mcp_server/policies/registry.py`):
  - One table maps tool → required scopes.
  - `secured_tool()` is the only registration path; it applies `require_scopes` from the table (L2: hidden *and* uncallable, G5).
  - `assert_policy_coverage()` runs at startup and refuses to serve on a tool without a policy, a policy without a tool, a weakened or missing gate, or non-lowercase names.
- **Two independent checks:** L2 (FastMCP gate on *token* scopes) and L3 (each service calls `POLICY.authorize` on *effective* permissions = DB ∩ token). A test proves an over-scoped token passes L2 and is stopped by L3.
- **Domain services** (`employee_service.py`, `hr_services.py`). Principal first, authorization before any query, `org_id` filtering on every statement (ADR-14). Business rules:
  - **Leave:** no overlap with pending/approved leave, paid-leave quota, at most 30 days, at most 14 days back-dated, no year crossing, valid status transitions only, **no self-approval**.
  - **Employees:** update field allow-list (never `user_id`/`org_id`/`employee_code`/`employment_status`), manager-cycle check (recursive CTE).
  - **Deactivation:** never yourself; cascades to disabling the account, bumping `token_version` and revoking refresh tokens; respects the last-admin guard.
  - **Ranges:** attendance ≤ 92 days, audit window ≤ 31 days.
- **Safe inputs:** every parameter is typed and bounded (UUIDs, dates, `Literal` enums, page size ≤ 100, string lengths); unknown arguments are rejected. **No identity parameters**: self-service tools take no employee ID, and `create_employee` has no `user_id`/role input.
- **Safe outputs:** typed view models (`domain/dto/views.py`, `extra="forbid"`), a declared output schema per tool, opaque keyset cursors (strictly decoded; tenant filter always applied), and tool annotations (read-only, destructive, idempotent).
- **Errors:** `secured_tool()` translates domain errors at the tool boundary into `code: message (request_id=…)` and rolls back the request transaction. Internal reasons are only logged.
- **L2 denials as policy decisions:** `ToolGateDecisionMiddleware` classifies a gate denial (`NotFoundError`, G5) using the registry and the token's scopes, and publishes it through `POLICY.record()`, ready for Phase 9's audit log. The client still sees the same "Unknown tool" as for a nonexistent tool.

## Files created / modified
- **New:**
  - `domain/dto/views.py`, `domain/pagination.py`
  - `domain/repositories/{employees,hr_records}.py`, `domain/services/{employee_service,hr_services}.py`
  - `mcp_server/policies/registry.py`, `mcp_server/tools/{common,employees,hr}.py`, `mcp_server/middleware/tool_gate.py`
  - Tests: `tests/mcp/test_tools.py`, `tests/unit/test_tool_registry.py`, `tests/security/access_matrix.py`
- **Modified:**
  - `domain/policies/engine.py` (public `record()`), `domain/repositories/__init__.py` (`AnyRow` alias)
  - `mcp_server/{server.py, tools/system.py, middleware/request_context.py}` (`DomainErrorMiddleware` removed, see below)
  - Tests: `tests/mcp/{contract_server,test_fastmcp_contract}.py` (new pinned behaviour), `tests/unit/{test_phase5_units,test_policy_engine}.py`
  - Docs: `README.md`, `docs/framework-notes.md`

## Architectural decisions
| Decision | Reason |
|----------|--------|
| **Errors are translated at the tool boundary, not in middleware** | Found during this phase: FastMCP 4.2.10 wraps every tool exception in a *masked* `ToolError` before middleware sees it, so a middleware never receives the `DomainError`. Pinned by a new G5 contract test. The Phase 5 `DomainErrorMiddleware` was removed as ineffective. |
| **The tool-boundary rollback is defense in depth** | `RequestContextMiddleware` already rolls back on the `ToolError`. The wrapper also rolls back, so a failed call can never commit even if that framework behaviour changes. |
| **`whoami` kept** (18 tools) | Useful diagnostic; authenticated-only, no arguments, own identity only. Covered by the registry like every other tool. |
| **`create_employee` never creates or links accounts** | Removes the privilege-escalation path entirely (Phase 1 §7.2 allowed provisioning a new employee-only account). Account creation stays in the admin API (`user:manage`). |
| **Self-approval, self-deactivation and status-transition guards implemented now** in services | They are business invariants, not only record-scope rules. Phase 7 moves the record-level parts into policy rules (`DECIDE_LEAVE`, `DEACTIVATE_EMPLOYEE`) without behaviour change. |
| **Interim gate `get_employee` = `employee:read_all`** (plan) | No IDOR window before Phase 7 adds the self-or-org record rule. |

## Corrections during this phase
1. **Test-design flaw:** discovery tests first minted every token with *all* scopes regardless of role. The gate correctly exposed HR tools to such tokens. Real tokens from our AS carry only the user's permissions, so the fixture now mints realistic tokens, and over-scoped tokens are used only to prove L3.
2. **My first explanation of the error behaviour was incomplete.** I assumed exceptions became results before middleware. The pinned contract test showed middleware does see a (masked) `ToolError`, so it already rolled back. Comments and docs were corrected; the wrapper rollback stays as defense in depth.

## Tests executed
`uv run pytest` (full suite; live AS + live MCP over HTTP; real PostgreSQL), `ruff`, `ruff format`, `mypy` (strict, 92 files), `lint-imports` (3 contracts).

## Test results
- **420 passed, 0 failed** (236 security-marked). Coverage **93%** overall; new services 86–91%.
- **Plan test table, all ✔:**
  - **Discovery:** the exact tool set per role (employee 6, HR 16, admin 18), from `access_matrix.py`. Client consent hides tools even from admins.
  - **Employee → privileged tools directly:** "Unknown tool" (no oracle), a `denied` decision event with `missing_scope:…`, and the DB unchanged.
  - **L2 vs L3:** an over-scoped token sees the tool and is forbidden by L3.
  - **HR/admin happy paths:** employee lifecycle, leave decisions, attendance, departments, audit query (tenant-scoped), user permissions, deactivation cascade (the target's MCP token → 401 on its next call).
  - **Untrusted arguments:** bad UUID, `limit=10000`, oversized strings, missing argument, injected `employee_id`/`role`/`user_id`, unknown enum, garbage cursor → rejected without tracebacks. A 2-year range → `invalid_argument`.
  - **Business errors:** overlap/quota → `conflict`; deciding a non-pending request → `conflict`; HR self-approval → `forbidden`; manager cycle → `conflict`; admin self-deactivation → `forbidden`; plus 13 coded validation and not-found cases.
  - **Case-variant tool name:** unknown.
  - **Startup coverage:** 5 failure modes refuse to start.
  - **Output:** structured output validates against each tool's declared schema.
  - **Tenant isolation:** another org's employee → `not_found`; paginated listing and departments stay within the tenant.
- No permission literals anywhere in `app`, `core`, `database`, `domain`, `mcp_server` or `mcp_client`.

## Remaining issues / deviations
1. Record-level authorization (self vs org scope for target IDs, the `Scope`-mandatory repositories, forced RLS) is Phase 7 as planned. Until then, target-ID tools require `*_all`.
2. `deactivate_employee`'s `reason` is accepted but not yet stored; Phase 9's audit log records it.
3. Leave `reason` is free text written by employees and returned to HR/LLM contexts. It's marked in the view model as data, and Phase 9 adds the planned `untrusted_text` wrapping and length policy.
4. No Docker re-verification this phase: the changes are inside the MCP server, and the live-stack tests run both servers over real HTTP.
5. Phase 6 is **not committed yet**.

## Next phase
**Phase 7: Resource-level authorization & data isolation.**
- Record-level rules registered in the policy engine.
- `Scope`-mandatory repositories (`apply_scope`), and `get_employee` relaxed to `employee:read` with the self-or-org rule.
- View-tier DTOs.
- Migration 0007: enable + FORCE RLS, with the audit policy.
- The matrix-driven IDOR/cross-tenant suite over MCP *and* FastAPI, plus the access-matrix completeness test (R-02).
