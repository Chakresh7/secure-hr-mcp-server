# Phase 7: Resource-Level Authorization & Data Isolation

## Objective
Enforce **record-level** access in the service and repository layers, with PostgreSQL Row-Level Security as an independent backstop. Prove with an exhaustive test matrix that no principal can read or modify a record outside its scope: no IDOR, no cross-tenant leakage, no privilege escalation.

> project.md calls this "one of the most important requirements". This phase is the core of the project.

## Prerequisites
Phase 6 approved. Tools temporarily require `*_all` for target-ID access.

## Scope
**In:** ABAC rules in the policy engine, scoped repository queries, view-tier DTO redaction, tenant context propagation, RLS policies + `FORCE ROW LEVEL SECURITY`, the IDOR/cross-tenant security suite, and relaxing the Phase 6 temporary restrictions.
**Out:** manager hierarchy access (deferred, see Phase 1 open question).

## Design: four independent enforcement points

```mermaid
flowchart TD
    A[Tool: get_employee employee_id=X] --> B{L3 Policy engine<br/>authorize_action READ_EMPLOYEE}
    B -- "has employee:read_all" --> C[scope = ORG]
    B -- "only employee:read" --> D[scope = SELF]
    B -- "neither" --> Z[deny → forbidden + audit]
    C --> E[L4 Repository<br/>WHERE org_id = :p_org AND id = :X]
    D --> F[L4 Repository<br/>WHERE org_id = :p_org AND id = :X AND user_id = :p_user]
    E & F --> G[(L5 Postgres RLS<br/>org_id = current_setting app.org_id)]
    G -- row --> H[L6 DTO by view tier]
    G -- no row --> Y[not_found + audit denied:not_in_scope]
```

### Design decisions
| Decision | Rationale |
|----------|-----------|
| **`authorize_action` returns a `Grant(scope, reason)`** (interface defined in Phase 1 §6 / Phase 4): `Scope.SELF` or `Scope.ORG`, or it raises. Repositories *require* a `Scope` argument (no default). Scope widening to `ORG` uses the **effective** (token-intersected) permissions | The authorization decision becomes the query filter. There is no code path that queries without a scope. A client consented only to `employee:read` cannot get org-wide reads even if the user is HR. |
| **Repositories build filters from `(principal, scope)` with a shared helper** `apply_scope(stmt, model, principal, scope)` | Centralized. Prevents per-query mistakes ("forgot the org filter"). |
| **Fetch-then-check is forbidden for reads.** The filter goes into SQL | Prevents TOCTOU and accidental loading of other tenants' data into memory. |
| **Writes use the same scoped lookup**, `SELECT ... FOR UPDATE` within scope, and then apply the business rules | Update and deactivate cannot target out-of-scope rows. |
| **Out-of-scope → `not_found`** to the caller. The audit log records `denied` with the reason | No existence oracle (enumeration). |
| **ABAC rules registered in the engine:** `READ_EMPLOYEE`, `UPDATE_EMPLOYEE` (no self-edit of designation/department/status via HR tools unless admin), `DEACTIVATE_EMPLOYEE` (not self), `READ_ATTENDANCE`, `READ_LEAVE`, `SUBMIT_LEAVE` (employee = self), `DECIDE_LEAVE` (`requester.user_id != principal.user_id`, status pending), `READ_DEPARTMENT`, `READ_AUDIT`, `READ_USER_PERMISSIONS` | Business policies live in one module with one test file per rule. |
| **RLS: set the tenant GUC per transaction:** `SELECT set_config('app.org_id', :org, true)` (transaction-local), plus `app.user_id`. Executed by the session middleware (API and MCP) right after `BEGIN` | `true` = `SET LOCAL` semantics, safe with connection pooling (no tenant bleed between pooled connections). |
| **RLS policies:** tenant isolation on all tenant tables (`USING (org_id = current_setting('app.org_id')::uuid)` with a `WITH CHECK` equivalent). `FORCE ROW LEVEL SECURITY`. Runtime role `hr_app` is not the owner and is `NOBYPASSRLS` | Even if an application filter is missed, cross-tenant rows are invisible. |
| **Which tables get RLS:** the *tenant tables* listed in Phase 1 §4. Credential tables are excluded (looked up by hash). Login uses `auth_lookup_login()` (ADR-11) | Keeps login and refresh working without BYPASSRLS. |
| **`audit_logs` RLS:** `SELECT USING (org_id = current_setting('app.org_id', true)::uuid)`; `INSERT WITH CHECK (org_id IS NULL OR org_id = current_setting('app.org_id', true)::uuid)`. Pre-auth events (unknown user, bad token) are written with `org_id = NULL`, so they are visible only to the owner/ops role, not to tenant admins | The separate audit session (Phase 9) must also set the GUC. Unattributed events cannot leak into any tenant's audit view. |
| **The `users` RLS policy also protects `user_roles` reads:** RBAC queries always join through `users`. A test asserts that querying `user_roles` alone for another org's user returns nothing usable | `user_roles` has no `org_id`. Isolation comes through the join, and the ADR-14 service check covers writes. |
| **Missing GUC → zero rows**: use `current_setting('app.org_id', true)` (returns NULL) so no tenant context means no data | Fail closed. |
| **Self-scope in RLS: no (v1).** RLS enforces only tenant isolation. Self-scope stays in L3/L4 | Self-scope in RLS needs per-role policy branching that duplicates L3 logic in SQL. Tenant isolation gives most of the defense-in-depth value at low complexity. Documented as a possible v2 hardening step. |
| **System/background jobs** (seed, migrations) use the owner role or an explicit `hr_system` role with BYPASSRLS. The app never does | Clear separation. |
| **View-tier DTOs:** `EmployeeSelfView` (own full profile minus internal IDs), `EmployeeDirectoryView` (name, department, designation; for HR lists), `EmployeeHRView` (+ joining date, status, manager, employee_code), `EmployeeAdminView` (+ linked username, is_active). Never: password_hash, token data, email of others to non-HR | Data minimization in LLM context (project.md rule 16). |

## Tasks
1. `domain/policies/scope.py` (`Scope` enum) and `domain/policies/rules/*.py` (one module per aggregate), registered in the engine.
2. `domain/repositories/base.py` with `apply_scope`. Refactor every repository method to take `scope` (mypy enforces it).
3. Update services: `scope = engine.authorize_action(principal, Action.X, target)` → repository → DTO tier chosen by permission.
4. Relax the Phase 6 temporary restrictions: `get_employee` gate back to `employee:read` (self allowed via the rule).
5. `database/session.py`: `set_tenant_context()` implementation, wired into the API dependency and MCP session middleware.
6. Migration `0007_enable_rls`: policies, `FORCE ROW LEVEL SECURITY`, and verification that `hr_app` lacks BYPASSRLS.
7. Security test suite (below), driven by a declarative matrix file `tests/security/access_matrix.py`.

## Files created / modified
`domain/policies/{scope.py,rules/*.py}`, `domain/repositories/*.py`, `domain/services/*.py`, `domain/dto/*.py`, `database/session.py`, `app/api/dependencies/db.py`, `mcp_server/middleware/session.py`, `migrations/versions/0007_enable_rls.py`, `tests/security/{access_matrix.py,test_idor.py,test_cross_tenant.py,test_rls.py,test_privilege_escalation.py,test_redaction.py}`.

## Tests (resource-level tests from project.md §11, and more)
**Matrix-driven** (`access_matrix.py`): for every **MCP tool/resource and every FastAPI route** that takes a target × actor ∈ {employee, hr, admin} × target ∈ {self, same-org other, other-org} → expected ∈ {ok, not_found, forbidden}. Generates ~250 cases. MCP cases run over real streamable HTTP and API cases over httpx, all against real Postgres. The same matrix also drives the discovery-set tests (Phase 6).

| Test | Expected |
|------|----------|
| Employee → own record (get_my_profile, get_employee(self)) | ok, SelfView |
| Employee → another employee's record | `not_found`. Audit row `denied`. |
| Employee → another's attendance or leave via any tool | `not_found`/`forbidden` |
| HR → other employee same org | ok, HRView |
| Admin → any employee same org | ok, AdminView |
| HR or admin of org A → employee of org B (valid UUID) | `not_found` |
| HR approves own leave | `forbidden` (`self_approval`) |
| Approve an already approved or rejected request | `conflict` |
| Employee submit_leave_request with an injected `employee_id` field | `invalid_argument` (extra forbidden) |
| update_employee attempting to change `org_id`/`user_id` | `invalid_argument` |
| Admin deactivates self | `forbidden` |
| HR update_employee on **own** record (designation/department) | `forbidden` (self-edit rule) |
| HR update_employee setting `manager_id` to create a cycle | `conflict` |
| HR token with client-limited scope `{employee:read}` → get_employee(other) | `not_found` (scope stays SELF) |
| Keyset `cursor` crafted from org B row values | Only org A rows. The scope filter wraps the cursor predicate |
| Unattributed audit row (`org_id NULL`) | Not visible to any tenant admin via `get_audit_logs` |
| `get_department_employees(org B dept)` by HR of org A | `not_found` |
| **RLS backstop:** call a repository with a deliberately *unscoped* raw query (test-only helper) under org A's GUC | Zero org-B rows returned. |
| **RLS fail-closed:** a query with no GUC set | Zero rows. |
| **Pool bleed:** run org A request then org B request on the same pooled connection | Each sees only its tenant. |
| Redaction | Field-set assertions per view tier. A recursive scan of every tool response asserts no `password_hash`, `token`, `secret` keys. |
| Property-based (hypothesis) | For random principals and target IDs, a principal without `employee:read_all` never receives an employee with `user_id != principal.user_id`. |

## Acceptance criteria
- [ ] The full matrix is green. Every `not_found` denial produces a `denied` audit record (asserted).
- [ ] mypy proves every repository read and write takes a `Scope`.
- [ ] `pg_policies` shows policies on every tenant table. `hr_app` is non-owner and NOBYPASSRLS (asserted in a test).
- [ ] No tool parameter can influence identity or tenant (reviewed + tested).
- [ ] **R-02 conditions met:**
  - [ ] Ownership decided only in `authorize_action`. Filters applied only through `apply_scope`.
  - [ ] import-linter contract blocks `mcp_server/{tools,resources,prompts}` and `app/api/routes` from importing `domain/repositories` or `database/`. It is CI-blocking.
  - [ ] **Access-matrix completeness test** (moved forward from Phase 10): every registered tool, resource, template, prompt and FastAPI route has a matrix row, otherwise the build fails.
  - [ ] Mock guard: `tests/security/` fails if a `PolicyEngine` or repository is patched.
- [ ] `deactivate_employee` revokes the target's RT families and bumps `token_version` (R-01). Tested on API and MCP.

## Risks
- **RLS performance:** policy predicates must be indexable (`org_id` leading in composite indexes). Check `EXPLAIN` on list queries.
- **Forgotten `set_tenant_context`:** fails closed (zero rows) and tests catch it. That is the desired failure mode.
