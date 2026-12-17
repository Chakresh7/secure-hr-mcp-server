# Phase 4: RBAC & Permission Management

## Objective
Build one central, database-backed, deny-by-default authorization engine in `domain/policies/`. FastAPI and FastMCP both consume it. This phase also replaces the Phase 3 bootstrap admin check and adds the RBAC admin APIs.

## Prerequisites
Phase 3 approved. `Principal` exists. The role/permission reference data is seeded.

## Scope
**In:** permission catalogue (typed), permission resolver, policy engine (RBAC + ABAC hooks), FastAPI `require_permission` dependency, RBAC admin endpoints, `token_version` bump on role change.
**Out:** record-level rules for specific entities (Phase 7 adds them to the same engine); MCP integration (Phase 5/6).

## Design decisions
| Decision | Rationale |
|----------|-----------|
| **`Permission` is a `StrEnum`** in `domain/policies/permissions.py`. The DB `permissions` table must match it (startup check and test) | Typos become type errors. Code and DB cannot drift silently. |
| **Code is the source of truth for *which permissions exist*. The DB is the source of truth for *who has them*** | Adding a permission is a code + migration change (reviewed). Granting one is a runtime admin action (audited). |
| **`PermissionResolver.resolve(user_id) → frozenset[Permission]`** with one SQL query joining `user_roles → role_permissions → permissions` | Dynamic resolution. A single indexed query. |
| **Resolve per request, memoized for the request only** (a ContextVar or `request.state`). **No cross-request cache in v1** | Revocation takes effect immediately. ~1 ms query. A TTL cache is easy to add later, but stale permissions are a security bug. |
| **The principal loader merges user and permission loading** into one round trip (user row + aggregated `array_agg(permission)`) | Keeps the per-request cost at one query. |
| **The policy engine has two entry points** (interface fixed in Phase 1 §6): `authorize(principal, *perms) -> None` (raises `Forbidden`) and `authorize_action(principal, Action, target) -> Grant(scope, reason)` (raises `Forbidden`/`PolicyNotDefined`). Rules are registered in Phase 7 | One place for all decisions. Coarse and fine checks share auditing and deny semantics. The return type is defined now so Phase 7 does not change the signature. |
| **`PrincipalLoader.load(claims, *, token_scopes=None)`**: sets the tenant GUC from `org`, loads the user under RLS, and computes `permissions = db_perms ∩ token_scopes` when `token_scopes` is given (MCP). API tokens pass `None` | One loader for API and MCP. Intersection enforces client consent (ADR-04). |
| **Role assignment is same-org only** (ADR-14): actor and target user must share `org_id`, otherwise 404 | Roles are global definitions, so without this check an org A admin could grant org B users admin. |
| **Deny by default:** an unknown action or missing rule raises `PolicyNotDefined` (500 in dev, deny + alert in prod). Missing permission raises `Forbidden` | Forgetting to define a policy fails loudly. |
| **"Unless" rules for admin are not wildcards.** Admin has an explicit full list of permissions. There is no `*` | Explicit grants are auditable. A wildcard would silently grant future sensitive permissions. |
| **Role changes bump the target user's `token_version`.** Any change to `role_permissions` (only possible through a reviewed migration) bumps `token_version` for **every holder of that role**, using a shared migration helper `bump_token_version_for_role(role)` | Forces MCP clients to re-auth, so scopes in MCP tokens (Phase 5) stay consistent with the DB. Satisfies R-01 condition 3. |
| **Guardrails:** an admin cannot remove their own admin role, and the last admin in an org cannot be demoted | Prevents lock-out. |

## Tasks
1. `domain/policies/permissions.py`: `Permission` StrEnum (full catalogue from Phase 1 §7.1), `ROLE_MATRIX: dict[str, frozenset[Permission]]` used by migration `0003` and the drift test.
2. `domain/policies/resolver.py`: `PermissionResolver` (async, takes `AsyncSession`).
3. `domain/policies/engine.py`: `PolicyEngine` with `authorize`, `authorize_action`, `register_rule(action, rule_fn)`, and `Decision(allowed, reason)`. Each decision emits a structured event that the audit layer (Phase 9) can subscribe to.
4. `domain/services/principal_loader.py`: build a `Principal` from verified claims. Checks `is_active`, `token_version` and `org` match, and loads `employee_id` plus permissions. This is **the same loader the MCP server uses in Phase 5**.
5. `app/api/dependencies/authz.py`: `require_permission(*perms, mode="all")` returns a FastAPI dependency. Usage: `Depends(require_permission(Permission.USER_MANAGE))`.
6. `domain/services/rbac_service.py`: `assign_role`, `revoke_role`, `list_roles`, `list_permissions`, `effective_permissions(target_user_id)`. All take `principal` and call the engine internally (defense in depth even if a route forgets the dependency).
7. Routes `app/api/routes/admin_rbac.py`: endpoints from Phase 1 §8. Switch `admin_users.py` to `require_permission(USER_MANAGE)`.
8. `/auth/me` now returns roles and effective permissions.
9. Startup check: on boot, compare the `Permission` enum with the DB `permissions` table. Refuse to start on mismatch.

## Files created / modified
`domain/policies/{__init__,permissions,resolver,engine,decision}.py`, `domain/services/{principal_loader,rbac_service}.py`, `app/api/dependencies/authz.py`, `app/api/routes/admin_rbac.py`, modified `app/api/routes/{admin_users,auth}.py`, `app/main.py` (startup check), tests below.

## Tests (RBAC tests from project.md §11)
| Test | Expected |
|------|----------|
| Truth table (parametrized): every role × every permission | `authorize` matches `ROLE_MATRIX` exactly, both allowed and denied cells. |
| Additive roles | A user with `employee`+`hr` gets the union. |
| No roles | Empty permission set. Every protected endpoint returns 403. |
| Missing authentication | 401 on every protected route (route-table-driven test that iterates `app.routes`). |
| Employee calls an admin endpoint | 403, problem+json, no detail leak. |
| HR calls `/admin/users` | 403 (HR lacks `user:manage`). |
| Admin calls the RBAC endpoints | 200. |
| Dynamic revocation | Revoke HR from a user, then their *still-valid* token is rejected (`ver` bump) **and** a new token lacks the permission. |
| R-01: role **assignment** | The existing token is rejected (`ver` bump), so newly granted scopes only arrive through re-auth. |
| R-01: `role_permissions` mapping change via the migration helper | Every holder's existing token → 401. Non-holders unaffected. |
| Undefined policy | `authorize_action` with an unregistered action raises `PolicyNotDefined`. |
| Self-demotion and last-admin guard | 409 conflict. |
| Privilege escalation: HR → `PUT /admin/users/{self}/roles/admin` | 403. |
| Privilege escalation: employee → any `/admin/*` with a valid token | 403. |
| Cross-tenant role grant: org A admin → assign `admin` to an org B user | 404. No row inserted. |
| Scope intersection (unit) | `db={a,b,c}`, `token_scopes={a}` → effective `{a}`. `token_scopes=None` → `{a,b,c}`. |
| Enum/DB drift | Inserting an unknown permission into the DB fails the startup check. |
| Route coverage test | Every route except an explicit public allow-list (`/auth/login`, `/auth/refresh`, `/.well-known/*`, `/healthz`, `/readyz`) declares an auth dependency. |

## Acceptance criteria
- [ ] No permission strings outside `permissions.py` (ruff custom rule or grep test).
- [ ] No authorization logic in route bodies. Only dependencies and service calls.
- [ ] All RBAC tests green. Earlier phases still green.

## Risks
- **Per-request DB permission resolution under load:** measure in Phase 10. Fallback: a short TTL (≤5 s) cache keyed by `(user_id, token_version)` so role changes still invalidate it.
