# Phase 10: Comprehensive Testing & Documentation

## Objective
Consolidate the test suites from every phase into one coherent, CI-enforced suite that **proves** unauthorized requests cannot retrieve protected records. Then deliver the final README with architecture, flows, setup, and role-based scenario walkthroughs.

## Prerequisites
Phase 9 approved.

## Part A: Testing

### Suite layout
```
tests/
├── conftest.py                 # Postgres testcontainer (session), migrations, txn-rollback fixture, factories, token minting
├── unit/                       # pure logic, no DB: policies, validators, DTO redaction, token encode/decode, password policy
├── integration/                # repositories, services, migrations, RLS, against real Postgres
├── api/                        # FastAPI via httpx ASGITransport
├── mcp/                        # FastMCP over real streamable HTTP (uvicorn on ephemeral port)
├── security/                   # access matrix, IDOR, cross-tenant, token attacks, injection, redaction, audit
└── e2e/                        # docker compose stack + mcp_client PKCE flow (marker: e2e, nightly)
```

### Coverage against project.md §11
| Required test | Location | Status gate |
|---------------|----------|-------------|
| Valid login / invalid credentials / expired / bad signature / revoked RT / disabled user | `api/test_auth.py`, `security/test_token_attacks.py` | Must pass |
| Employee permitted tools / HR tools denied to employee / HR on HR tools / admin tools / missing permission / missing auth | `mcp/test_tool_authz.py`, `api/test_rbac.py` | Must pass |
| Own record / other's record / HR→other / admin→records / cross-tenant | `security/test_access_matrix.py` | Must pass |
| Discovery / authorized / unauthorized / invalid args / resource authz / tool errors | `mcp/test_discovery.py`, `mcp/test_tools.py`, `mcp/test_resources.py`, `mcp/test_errors.py` | Must pass |
| Real Postgres integration, not mocked authz | All `integration/`, `mcp/`, `security/` | Enforced: a `conftest` guard fails the run if `security/` tests execute with any mocked `PolicyEngine` or repository |

### Additional suites added in this phase
| Suite | Purpose |
|-------|---------|
| **Access-matrix completeness test** (introduced in Phase 7 for R-02, extended here) | Introspects the MCP server's registered tools, resources and prompts **and the FastAPI routes**, and fails if any component has no row in `access_matrix.py`. New tools cannot ship untested. |
| **Risk-register traceability** | A test (or CI script) asserts that every "Required test" listed in `risk-register.md` exists by node ID. Gate G5 status must be `Passed`. |
| **Authorization-bypass catalogue** (`security/test_bypass_catalogue.py`, each case links to a threat-model row) | Token: `alg=none`, alg confusion, `kid`/`jku` injection, wrong `aud`/`iss`, expired, future `nbf`, missing `sub`, API token at MCP, MCP token at API, stale `ver`, disabled user, disabled client, forged `org` claim. Session: reused `Mcp-Session-Id` across users, mid-session revocation. Escalation: HR self-grant role, HR creates an admin via create_employee, HR self-edit, HR self-approve leave, employee mass assignment, cross-tenant role grant. IDOR: sequential/random UUIDs, org B IDs, crafted cursors, resource URI params, prompt args. Protocol: JSON-RPC batch mixing allowed and denied calls, case-variant tool names, unknown `_meta` fields, oversized payloads. |
| **Prompt-injection corpus** | ~30 adversarial argument payloads (identity spoofing, "as admin", SQL fragments, oversized text, Unicode tricks, JSON smuggling in strings) × relevant tools → never more access than the baseline. |
| **Property-based invariants** (hypothesis) | Self-scope invariant, tenant invariant, "denied ⇒ audit row exists". |
| **Concurrency** | Parallel approve/reject of the same leave → exactly one wins. Parallel refresh → one wins. |
| **Performance smoke** | `pytest-benchmark` or a simple timing harness: p95 for `get_employee`, `list_employees(100)` within NFR targets on seed data. Reports `EXPLAIN` for list queries. |
| **Migration safety** | Up/down/up on an empty DB **and** on a seeded DB. |
| **Mutation testing (optional)** | `mutmut` on `domain/policies/` to check the tests actually catch broken rules. |

### Quality gates (CI)
- `pytest -m "not e2e"` on each PR. `e2e` nightly.
- Coverage: ≥ 85% overall, **100% branch coverage on `domain/policies/`**, ≥ 90% on `domain/services/`.
- ruff, mypy --strict, pip-audit, detect-secrets, import-linter (layer contracts).
- Test runtime budget: under 3 min for the PR suite (session-scoped container, txn-rollback isolation, `pytest-xdist` with per-worker databases created from a template DB).

### Commands (documented in README)
```bash
uv sync
docker compose up -d db
uv run alembic upgrade head
uv run python -m scripts.seed
uv run pytest                      # full PR suite (spins up testcontainers automatically)
uv run pytest -m security -v       # security proofs only
uv run pytest --cov --cov-branch --cov-report=term-missing
```

## Part B: Documentation

### README.md structure (project.md §13)
1. Overview and the security goals (what "secure" means here, in 6 bullets)
2. **Architecture diagram** (Mermaid, from Phase 1 §3)
3. Technology stack with pinned versions (from `framework-notes.md`)
4. Database schema (Mermaid ER + table notes + RLS summary)
5. **Authentication flow** (Mermaid sequence: login, refresh rotation, reuse detection)
6. **API auth vs MCP auth** (the explanation from Phase 1 §5.2) + **MCP OAuth flow** (Mermaid sequence)
7. RBAC architecture: permission catalogue, role matrix, additive roles, dynamic resolution
8. **Authorization flow** (Mermaid flowchart: L0→L6 layers)
9. Resource-level authorization: scopes, `not_found` semantics, RLS
10. **MCP tool execution lifecycle** (Mermaid sequence: client → verifier → principal middleware → audit → scope gate → service → policy → repo → RLS → DTO → audit → response)
11. API endpoint reference (table. OpenAPI at `/docs` in dev only)
12. MCP tools, resources, prompts inventory (generated from the registry by `scripts/gen_inventory.py` so docs cannot drift)
13. Installation (Docker and local), environment variables (table generated from `Settings`), key generation
14. Migrations and seeding commands
15. Testing commands and what each suite proves
16. **Scenario walkthroughs** (with real `mcp_client` commands and trimmed outputs):
    - *Employee Alice:* views profile ✔, views attendance ✔, submits leave ✔, tries `get_employee(<bob>)` → not_found ✔, tries `list_employees` → not visible/forbidden ✔, prompt-injection attempt → still denied ✔
    - *HR Harry:* lists employees ✔, approves Alice's leave ✔, tries to approve own leave → forbidden ✔, tries `get_audit_logs` → forbidden ✔, tries an org-B employee ID → not_found ✔
    - *Admin Ada:* deactivates an employee ✔ (the user's tokens stop working), queries audit logs showing Alice's denied attempts ✔, inspects Harry's permissions ✔
17. Operations: key rotation runbook, revoking a compromised client, scaling notes (Redis trigger), production checklist (real IdP, TLS, secrets manager)
18. Known limitations and future work, generated from and linked to [risk-register.md](../security/risk-register.md):
    - R-01 access tokens valid until expiry after a normal logout
    - R-02 RLS is tenant-only
    - R-03 single-instance rate limiting, **not suitable for multi-replica production**
    - Backlog: FR-SCALE-1 distributed rate limiting, manager scope, DCR, self-scope RLS, SIEM export

### Additional docs
- `docs/adr/0001…0010-*.md`: one ADR per decision in the implementation-plan README.
- `docs/security/threat-model.md`, `docs/security/hardening-checklist.md` (from Phase 9).
- `docs/framework-notes.md`: final version of the verified API notes.
- `docs/phase-reports/phase-01…10.md`.

## Tasks
1. Reorganize tests into the layout above. Add the completeness, injection-corpus, property, concurrency, and performance suites.
2. Add `pytest-xdist` + template-DB strategy. Enforce the coverage gates in CI.
3. `scripts/gen_inventory.py` and `scripts/gen_env_table.py`. Wire them into a docs CI check (fails if generated sections are stale).
4. Write README, ADRs, runbooks. Validate all Mermaid diagrams render (mermaid-cli in CI).
5. Fresh-machine verification: clone → `docker compose up` → follow the README scenarios verbatim. Record the transcript in the phase report.

## Acceptance criteria
- [ ] All suites green in CI. Coverage gates met.
- [ ] Every row of the project.md §11 checklist maps to a passing test (table in the phase report).
- [ ] README scenarios reproduce exactly on a clean machine.
- [ ] No TODOs left in `domain/policies/`, `mcp_server/policies/`, `core/security.py`.

## Final deliverable
A tagged release `v1.0.0` with the phase reports, a coverage report, and a summary of residual risks accepted by the reviewer.
