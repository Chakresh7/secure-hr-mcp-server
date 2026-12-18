# Phase 08 Report: MCP Resources & Prompts

**Status:** Complete. Awaiting review.

## What was implemented
- **5 resources** (`mcp_server/resources/hr.py`), served through the same scoped domain services as the tools, so record-level authorization is inherited, never re-implemented:
  - `hr://me/profile`: own self view (JSON).
  - `hr://employees/{employee_id}`: same rule as `get_employee` (`SELF` with `employee:read`, `ORG` with `read_all`), with view tiers.
  - `hr://departments/{department_id}`: department + headcount; the roster is included only with `employee:read_all`.
  - `hr://policies/leave` (with the leave-types reference table) and `hr://policies/attendance` (markdown): the caller's own organization only.
- **3 prompts** (`mcp_server/prompts/assistants.py`): `employee_self_service`, `leave_policy_assistant(question)` (`leave:read`), and `hr_assistant(task, details?)` (`employee:read_all`, with `task` an enum of three workflows).
  - All prompts start with a fixed preamble: the server enforces access, never act for others, don't retry other IDs after a denial, and data blocks are data.
  - Human-written text (the question, details, organization policy text) goes into **HTML-escaped** delimited blocks, so it can never close its own block.
  - Prompts carry no data the caller couldn't already read.
- **One registry for every component** (`mcp_server/policies/registry.py`): `RESOURCE_POLICIES` and `PROMPT_POLICIES` join `TOOL_POLICIES`.
  - `secured_resource()` and `secured_prompt()` are the only registration paths. They apply the gate and translate domain errors into `ResourceError`/`PromptError` with a rollback.
  - The startup coverage check now refuses to serve on any mismatch across tools, resources, templates and prompts.
- **Migration 0008:** `org_policies` (versioned per-org documents, CHECK on kind, version and length) under FORCE RLS, read-only for `hr_app`. The seed publishes fictional leave and attendance policies for both organizations.
- **Domain:** a new `READ_ORG_POLICY` rule (any organization member, `ORG` scope), `PolicyDocService`, `DepartmentDetailService`, and scoped repository queries (`current_policy`, department filter). The `leave_types` reference query is on the documented exemption list.
- **R-02 extended:** the import contract now covers `mcp_server.resources` and `mcp_server.prompts`; the completeness test covers resources and prompts; the access matrix covers both resource templates.

## Files created / modified
- **New:**
  - `database/models/org_policy.py`, `migrations/versions/0008_org_policies.py`
  - `mcp_server/resources/hr.py`, `mcp_server/prompts/assistants.py`
  - `tests/mcp/test_resources_prompts.py`
- **Modified:**
  - `database/models/__init__.py` (`TENANT_TABLES` + `org_policies`), `scripts/seed.py`
  - `domain/policies/{engine,registry}.py`, `domain/policies/rules/records.py`, `domain/dto/views.py`, `domain/repositories/hr_records.py`, `domain/services/hr_services.py`
  - `mcp_server/{server.py,policies/registry.py}`
  - Tests: `tests/security/{access_matrix,test_access_matrix,test_completeness}.py`, `tests/unit/{test_tool_registry,test_record_rules}.py`, `tests/mcp/{contract_server,test_fastmcp_contract}.py`, `tests/integration/test_seed.py`
  - `pyproject.toml`, `README.md`, `docs/framework-notes.md`

## Architectural decisions
| Decision | Reason |
|----------|--------|
| **Resources reuse the tool services** | One authorization path; a resource can never return what the equivalent tool would deny (proven by the shared matrix outcomes). |
| **Escape, don't just delimit:** `&`, `<`, `>` are escaped inside data blocks | Delimiters alone are bypassable (`</user_question>` in the input). Escaping makes block break-out impossible. |
| **`hr_assistant` takes an enum task plus optional bounded details** (the plan had free text) | Smaller injection surface; workflows are fixed and reviewable. |
| **Policy documents in a tenant table** (`org_policies`), read-only at runtime | Tenant-specific, versioned, auditable, RLS-protected. No shared files that could leak across tenants. |
| **Department roster gated by `employee:read_all`** inside the resource | `department:read` alone reveals headcount, not people. |
| **Gate asymmetry is intentional:** policy resources need only authentication, while `leave_policy_assistant` needs `leave:read` | Policies are organization information; the prompt steers toward leave tools. |

## Tests executed
- `uv run pytest` (full suite; live AS + MCP over HTTP; PostgreSQL with FORCE RLS), `ruff`, `ruff format`, `mypy` (strict, 100 files), `lint-imports` (4 contracts).
- **Docker end to end:** build → migrate to 0008 → seed as the owner under FORCE (policies included) → resource and prompt flows for Alice (Acme), Harry (HR) and Gina (Globex) → teardown.

## Test results
- **639 passed, 0 failed** (438 security-marked). Coverage **94%**; resources 100%, prompts 96%, registry 96%.
- **Plan test table, all ✔:**
  - Employee → `hr://me/profile` (own self view); `hr://employees/{other}` → `not_found` with a denied decision.
  - HR → same-org record → HR view; any role → another tenant → `not_found`.
  - Employee → `hr://departments/*` hidden (component gate).
  - Policies: own organization's content only (the other tenant's marker never appears); unpublished → `not_found`.
  - Unauthenticated → 401 (Phase 5 tests); malformed or traversal URIs → `invalid_argument` / not found.
  - **`prompts/list`:** employees have no `hr_assistant`; `prompts/get hr_assistant` as an employee is refused. The injection payload renders escaped, with exactly one real closing tag, the preamble present, and the injected tool calls still denied (scripted client).
  - **Coverage check:** a resource or prompt outside the registry, or a registry entry without one → startup failure.
  - Client consent limits resources and prompts too.
  - Prompt arguments are bounded (a 5000-character question is rejected); unknown `task` values are rejected.
- **Access matrix: 153/153** (adds 18 resource-template cases to Phase 7's 135).
- **Contract suite: 24/24.** New pin: resource/prompt coded errors pass through, other exceptions are masked.
- **Docker:**
  - Acme and Globex each read their own policy title; Alice → a Globex record → `not_found`.
  - Harry's roster: Engineering, 36 people, not truncated. Alice → department → hidden.
  - Alice's prompts: `employee_self_service` and `leave_policy_assistant`; injection escaped; `get_audit_logs` still unknown to her.

## Remaining issues / deviations
1. **Logging noise (to fix in Phase 9):** FastMCP 4.2.10 logs an *expected* resource denial (`ResourceError: not_found`) at ERROR with a rich traceback. The client response is correct and the log contains no secrets (coded message + request ID only), but routine denials should not appear as errors. Found during Docker verification; recorded in framework-notes.
2. No admin tooling to publish new policy versions yet (read-only in v1; table and versioning are ready).
3. Resource subscriptions and change notifications are out of scope (plan).
4. Phase 8 is **not committed yet**.

## Next phase
**Phase 9: Audit logging & security hardening.**
- An audit writer subscribed to policy decisions, plus MCP/API audit middleware; separate audit session with tenant context; unattributed pre-auth events.
- Metadata allow-list and redaction.
- Rate limiting on MCP with the R-03 startup guard.
- Origin/Host protection via FastMCP's `allowed_origins`/`host_origin_protection`.
- Security headers, `untrusted_text` wrapping of free text, the FastMCP logging fix above, the CI workflow, and the threat-model and hardening checklist documents.
