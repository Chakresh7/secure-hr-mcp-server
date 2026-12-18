# Phase 07 Report: Resource-Level Authorization & Data Isolation

**Status:** Complete. Awaiting review.

## What was implemented
- **Record-level rules (L3)** (`domain/policies/rules/records.py`): 14 registered actions; `assert_complete()` still guards against missing rules.
  - **Reads:** `READ_EMPLOYEE`, `READ_ATTENDANCE` and `READ_LEAVE` return `ORG` with the org-wide permission and `SELF` with the self permission; otherwise they refuse. They use *effective* permissions (DB ∩ token), so a client consented only `employee:read` stays at `SELF` even for HR or admin users.
  - **Writes:** `UPDATE_EMPLOYEE`, `DEACTIVATE_EMPLOYEE` and `DECIDE_LEAVE` are evaluated twice. Before the lookup the permission decides and the scope is `ORG`; after the target row is locked within that scope, owner constraints apply: `self_edit`, `self_target`, `self_approval`.
  - **Fixed scopes:** `SUBMIT_LEAVE` and `READ_OWN_ACCOUNT` are always `SELF`; `CREATE_EMPLOYEE`, `READ_DEPARTMENT`, `READ_AUDIT`, `MANAGE_USERS` and `MANAGE_ROLES` are `ORG`.
- **Scoped repositories (L4)** (`domain/repositories/scoping.py::apply_scope`):
  - The single place filters are added: `ORG` → tenant predicate; `SELF` → tenant + ownership predicate (`Employee.user_id`, `AttendanceRecord/LeaveRequest.employee_id`, `User.id`). No linked employee record means `SELF` owns nothing (a `false` predicate).
  - Every tenant-table function in `employees`, `hr_records` and `rbac` takes a keyword-only `scope` with no default. Filters live in the SQL (no fetch-then-check), and cursor predicates are ANDed with the scope.
  - User administration (`UserService`) and permission inspection (`RbacService`) also moved to scoped grants. The OAuth token-issuing path uses a separate, explicitly named bootstrap query (`access_for_token_grant`), like login, because no `Principal` exists yet.
- **`not_found` semantics:** an out-of-scope target is indistinguishable from a missing one. `domain/services/scoped.py::not_in_scope` publishes a `denied: not_in_scope` decision for the Phase 9 audit log.
- **View tiers (L6):** `EmployeeSelfView`, `EmployeeHRView` (+`has_user_account`) and `EmployeeAdminView` (+`username`, `account_active`), chosen by scope and permissions. Email and `user_id` never appear in any tier.
- **Migration 0007 (L5):** `ENABLE` + `FORCE` RLS on all tenant tables plus `audit_logs` and `user_roles`.
  - `audit_logs`: tenant reads; inserts may be `NULL`-org only (pre-auth events, invisible to every tenant).
  - `user_roles`: visible or writable only when the user is visible under `users` RLS.
  - The migration aborts if `hr_app` could bypass RLS.
- **Gate relaxed as planned:** `get_employee` now requires only `employee:read`, and the record rule decides `SELF` vs `ORG`.
- **R-02 enforcement:** a new import-linter contract (transports never import repositories or `database` directly), a repository signature test, the access-matrix completeness test, and a mock guard for all `security` tests.

## Files created / modified
- **New:**
  - `domain/policies/rules/records.py`, `domain/repositories/scoping.py`, `domain/services/scoped.py`
  - `migrations/versions/0007_enable_rls.py`
  - `tests/security/{test_access_matrix,test_isolation,test_properties,test_completeness}.py`
  - `tests/support/guards.py`, `tests/unit/test_record_rules.py`
  - `tests/support/live_stack.py` (moved from `tests/mcp/conftest.py` so `tests/security` can use it)
- **Rewritten:**
  - `domain/repositories/{employees,hr_records}.py`, `domain/services/{employee_service,hr_services}.py`
  - Large parts of `domain/repositories/rbac.py` and `domain/services/{rbac_service,user_service}.py`
- **Modified:**
  - `domain/policies/{engine,registry}.py`, `domain/dto/views.py`, `app/auth/oauth.py`
  - `mcp_server/{policies/registry.py,tools/employees.py,tools/hr.py}`
  - Tests: `tests/security/access_matrix.py`, `tests/conftest.py`, `tests/support/{accounts,app_fixtures}.py`; test files switched to `setup_engine`
  - Docs: `pyproject.toml`, `README.md`, `docs/framework-notes.md`, `docs/security/risk-register.md`

## Architectural decisions
| Decision | Reason |
|----------|--------|
| **Scopes come from rules; filters come from `apply_scope`; repositories require `scope`** | The authorization decision *is* the query filter. There is no code path that reads tenant data without a scope (R-02, enforced by type and test). |
| **Writes are authorized twice** (pre-lookup + post-lookup owner check) | The owner is only known after the scoped `FOR UPDATE` lookup. Both decisions are published, so the audit trail shows the self-targeting denial precisely. |
| **No self-edit for anyone** (the plan said "unless admin") | Stricter, simpler, no privilege path for an admin's own HR record. |
| **RLS on `user_roles` and `audit_logs`** (the plan relied on joins for `user_roles`) | Closes cross-tenant reads of role assignments at the database, without adding an `org_id` column. |
| **Test setup uses a superuser engine** (`setup_engine`) | FORCE RLS binds the owner, as intended. Owner-role code paths (seed, `create_admin`, migration helper) are still tested *as the owner*. |
| **Exhaustive enumeration instead of hypothesis** for the property checks | The domain is finite (6 people × 6 targets × 4 permission sets = 144 cases). Checking all of them is strictly stronger than random sampling. |
| **List and union tool results are wrapped in `{"result": …}`** | FastMCP behaviour (documented). Clients unwrap it. |

## Tests executed
- `uv run pytest` (full suite, live AS + MCP over HTTP, real PostgreSQL with FORCE RLS), `ruff`, `ruff format`, `mypy` (strict, 95 files), `lint-imports` (4 contracts).
- **Docker end to end:** build → migrate (0001–0007) → seed **as the owner under FORCE RLS** → the owner sees 0 employees without a tenant context → OAuth + MCP flows for Alice, Harry, Ada and Gina (Globex) → teardown.

## Test results
- **591 passed, 0 failed** (393 security-marked). Coverage **94%**; scoped repositories and services 88–98%.
- **Access matrix: 135/135.** 81 MCP cases (9 tools × 3 actors × 3 targets) and 54 API cases (6 routes × 3 × 3). Every `ok` response passed the secret-key scan, and every `not_found` published a `denied: not_in_scope` decision.
- **Plan test table, all ✔:**
  - Employee → own record ok (SelfView); another employee → `not_found`.
  - HR/admin → same-org records ok (HR/Admin views); another tenant → `not_found`.
  - HR self-approval → `forbidden`; deciding a decided request → `conflict`; injected `employee_id`/`user_id` → `invalid_argument`; admin self-deactivation → `forbidden`; HR self-edit → `forbidden`; manager cycle → `conflict`.
  - Client-limited HR/admin token → `SELF` scope (`not_found` for others).
  - A crafted cursor built from another tenant's row values → only own-tenant rows.
  - Unattributed audit rows are invisible to tenant admins.
  - Another tenant's department → `not_found`.
  - **RLS backstop:** an unscoped query as `hr_app` returns 0 foreign rows from 5 tables; no tenant context → 0 rows on every RLS table; cross-tenant insert → RLS violation and cross-tenant update → 0 rows; the pool-bleed test from Phase 2 still passes.
  - **Redaction:** exact field sets per view tier.
  - **Exhaustive properties:** 144 employee-read and 24 leave-listing combinations.
  - **R-01:** deactivation kills the target's API access token, refresh token and MCP token.
- **Docker:** every flow matched the design (see the report summary). No tracebacks in either container.

## Remaining issues / deviations
1. Audit **rows** for `denied` decisions are written in Phase 9; Phase 7 asserts the decision events that feed them.
2. Self-scope is not enforced in RLS (accepted risk R-02 v1; `app.user_id` is already set for a future v2 policy).
3. Manager-hierarchy access remains out of scope (Phase 1 decision).
4. `PolicyNotDefined` still maps to a generic 500 (Phase 4 note).
5. Phase 7 is **not committed yet**.

## Next phase
**Phase 8: MCP resources & prompts.** Resource and template registries with the same coverage checks; resources served through the scoped services (`hr://me/profile`, `hr://employees/{id}`, `hr://departments/{id}`, per-org leave and attendance policies in migration 0008 with RLS); three prompts with role-based visibility and prompt-injection-resistant templates; domain-error translation at the resource/prompt boundary (the Phase 6 finding applies there too).
