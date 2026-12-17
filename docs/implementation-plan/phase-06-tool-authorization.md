# Phase 6: MCP Tools & Tool-Level Authorization

## Objective
Implement all 17 MCP tools as thin, typed adapters over domain services. Gate each one with FastMCP's built-in scope checks (`require_scopes` or the version-verified equivalent), so unauthorized tools are **neither callable nor discoverable**. Add a startup check that fails if any tool lacks a declared policy.

## Prerequisites
Phase 5 approved. Spike notes confirm the component-auth API.

## Scope
**In:** domain services for employee, attendance, leave, department, audit and rbac (coarse permission checks only), tool modules, tool→scope registry, input and output models, error contract, discovery filtering.
**Out:** record-level rules (self vs other, same org, own-leave approval). Phase 7 adds those. **Until then, any tool that accepts a target ID is temporarily restricted to principals holding the `*_all` permission**, so nothing is exposed in between.

## Design decisions
| Decision | Rationale |
|----------|-----------|
| **Tool policy registry** `mcp_server/policies/registry.py`: `TOOL_POLICIES: dict[str, ToolPolicy(scopes: frozenset[Permission], mode="all")]`. A helper `secured_tool(name)` reads the registry and applies `auth=require_scopes(...)` | One table to review. No permission strings scattered across tool files (project.md: "do not duplicate authorization logic"). |
| **Startup coverage check:** after registration, every registered tool must be in `TOOL_POLICIES` and every registry entry must be registered. Otherwise the server raises on startup | Deny-by-default enforced mechanically (ADR-07). |
| **Scope gate (L2) and service check (L3) both run.** The tool gate uses token scopes. The service re-checks DB permissions | The token may be up to 10 min old. The DB is authoritative. Both are cheap. |
| **Custom auth callbacks only where the scope check cannot express the rule**, e.g. `get_user_permissions` (self always allowed, others need `rbac:read`) | Matches project.md: "custom authorization callbacks only when additional business policies are needed". |
| **Input models:** Pydantic v2, `model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)`. UUIDs typed as `UUID`, dates as `date`, enums as `Literal`/`StrEnum`, strings bounded (`max_length`), pagination `limit: int = Field(20, ge=1, le=100)`, date ranges ≤ 92 days (validator) | LLM-generated args are untrusted. Schema validation rejects junk before any DB access. |
| **No identity parameters.** `get_my_*` and `submit_leave_request` take no `user_id`/`employee_id`. No tool accepts `org_id` | The principal comes only from the token (ADR-05). |
| **Output models:** typed structured content (`EmployeeHRView`, `LeaveRequestView`, `Page[T]` with `next_cursor`). Tools never return ORM objects | Controls exactly which fields reach the LLM. |
| **Mutation tools cannot escalate privileges.** `create_employee` has no `user_id`/role input. It optionally provisions a new user that always gets only the `employee` role. `update_employee` uses the field allow-list from Phase 1 §7.2 (no `employment_status`, `user_id`, `org_id`, `employee_code`). Nothing in the HR tool surface touches `user_roles` | Role grants exist only in the admin API (`role:manage`). HR cannot mint HR or admin accounts through MCP. |
| **Tool name normalization:** tool lookup is exact and case-sensitive (FastMCP default; verify). The registry rejects names that differ only by case | Prevents `Get_Audit_Logs`-style registry-miss tricks. |
| **Tool annotations:** `readOnlyHint=True` for reads, `destructiveHint=True` for `deactivate_employee`, `idempotentHint` where applicable | Lets well-behaved hosts ask the user before destructive calls. |
| **Descriptions** state purpose, required role, and what the tool will *not* do ("returns only your own records") | Better LLM tool selection. Fewer denied calls. |

## Tool → scope registry (L2)
| Tool | Required scopes |
|------|-----------------|
| get_my_profile | employee:read |
| get_employee | employee:read *(Phase 6: employee:read_all; relaxed in Phase 7 once the self rule exists)* |
| list_employees | employee:read_all |
| create_employee | employee:create |
| update_employee | employee:update |
| deactivate_employee | employee:delete |
| get_my_attendance | attendance:read |
| get_employee_attendance | attendance:read_all |
| get_my_leaves | leave:read |
| submit_leave_request | leave:create |
| get_all_leave_requests | leave:read_all |
| approve_leave_request | leave:approve |
| reject_leave_request | leave:approve |
| list_departments | department:read |
| get_department_employees | department:read + employee:read_all |
| get_audit_logs | audit:read |
| get_user_permissions | custom: self, or rbac:read |

## Tasks
1. Domain services (`domain/services/{employee,attendance,leave,department,audit,rbac}_service.py`). Each method signature starts with `principal: Principal`. Each calls `engine.authorize(principal, Permission.X)` first. Business rules: leave overlap and quota, valid status transitions (`pending → approved|rejected` only), employee code generation, department and manager existence within the org.
2. DTOs in `domain/dto/` (three view tiers; field lists defined here, used fully in Phase 7).
3. `mcp_server/policies/registry.py` + `secured_tool` helper + `assert_policy_coverage(mcp)`.
4. Tool modules `mcp_server/tools/{employees,attendance,leaves,departments,admin}.py`. Each tool body follows the same pattern: `principal = current_principal(); result = await svc.method(principal, **validated); return OutputModel.from_domain(result)`.
5. Error mapping (already in middleware): `ValidationError → invalid_argument`, `Forbidden → forbidden`, `NotFound → not_found`, `Conflict → conflict`.
6. Update `mcp_client` with a `demo` command that runs a scripted scenario per role.

## Files created / modified
`domain/services/*.py`, `domain/dto/*.py`, `mcp_server/policies/registry.py`, `mcp_server/tools/*.py`, `mcp_server/server.py` (registration + coverage check), `mcp_client/client.py`, tests below.

## Tests (MCP + RBAC tests from project.md §11)
| Test | Expected |
|------|----------|
| Tool discovery per role | Employee sees exactly {get_my_profile, get_my_attendance, get_my_leaves, submit_leave_request, get_user_permissions} in Phase 6. `get_employee` joins this set in Phase 7, when its gate is relaxed to `employee:read`. The test reads the expected sets from `access_matrix.py`, so the change is a single data edit. HR sees its set. Admin sees all. Asserted as **exact sets** (no extra tools). |
| Employee calls an HR tool directly (bypassing discovery) | Rejected (`forbidden`/not found per FastMCP behaviour, recorded in framework-notes). Service never invoked (spy). |
| Token has the scope but the DB permission was revoked | L3 denies (`forbidden`). |
| HR calls HR tools | Success with the expected shape. |
| Admin calls `get_audit_logs` and `get_user_permissions(other)` | Success. |
| Missing authentication | 401 at transport. |
| Invalid arguments: bad UUID, extra field, `limit=10000`, 2-year date range, 10 kB string | `invalid_argument` with no DB query executed. |
| Business errors: overlapping leave, approving a non-pending request | `conflict`. |
| HR create_employee with injected `role="admin"` / `user_id=<admin user>` | `invalid_argument` (extra=forbid). The created user (if any) holds only `employee`. |
| L2 denial is audited | A denied `get_audit_logs` call by an employee produces a `denied` audit row (relies on the ordering confirmed in the Phase 5 spike). |
| Case-variant tool name (`GET_AUDIT_LOGS`) | Unknown tool error, no execution. |
| Startup coverage | A tool registered without a registry entry → server fails to start (unit test on `assert_policy_coverage`). |
| Output schema | Each tool's structured output validates against its declared output model. No field outside the model. |

## Acceptance criteria
- [ ] All 17 tools implemented, documented, typed and gated.
- [ ] Zero permission literals in `mcp_server/tools/*` (grep test).
- [ ] Discovery matrix test green for all three roles.

## Risks
- **Discovery filtering semantics differ by FastMCP version** (hidden vs listed-but-denied). The test asserts the confirmed behaviour. The security guarantee does not depend on hiding: invocation is always denied.
