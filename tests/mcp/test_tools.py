"""Phase 6: MCP tools and tool-level authorization, over real HTTP.

L2 = FastMCP gate on TOKEN scopes (hidden + uncallable). L3 = service check on
EFFECTIVE permissions (DB AND token). Both are exercised independently.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx
import jsonschema
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from domain.policies.engine import Decision
from domain.policies.permissions import ROLE_MATRIX, Permission, RoleName
from domain.policies.registry import POLICY
from mcp_client.rpc import RawMcp, RpcResult
from tests.security.access_matrix import ADMIN_TOOLS, DISCOVERY
from tests.support.accounts import Account, Org, create_org
from tests.support.app_fixtures import AccountFactory
from tests.support.live_stack import Stack

pytestmark = [pytest.mark.integration, pytest.mark.security]

ALL_SCOPES = tuple(p.value for p in Permission)


class Caller:
    """An authenticated MCP session for one account."""

    def __init__(self, rpc: RawMcp, token: str, account: Account) -> None:
        self.rpc, self.token, self.account = rpc, token, account

    async def call(self, name: str, **arguments: Any) -> RpcResult:
        return await self.rpc.request(
            "tools/call", {"name": name, "arguments": arguments}, token=self.token
        )

    async def ok(self, name: str, **arguments: Any) -> Any:
        result = await self.call(name, **arguments)
        assert result.status == 200 and result.error is None, result.body
        assert not result.result.get("isError"), result.result
        structured = result.result["structuredContent"]
        # FastMCP wraps non-object results (lists) in {"result": ...}.
        return structured.get("result", structured) if set(structured) == {"result"} else structured

    async def tools(self) -> set[str]:
        listed = await self.rpc.request("tools/list", {}, token=self.token)
        return {t["name"] for t in listed.result["tools"]}


def error_text(result: RpcResult) -> str:
    if result.error is not None:
        return str(result.error.get("message", ""))
    assert result.result.get("isError"), result.result
    return " ".join(c.get("text", "") for c in result.result["content"])


@pytest.fixture
async def http() -> Any:
    async with httpx.AsyncClient(timeout=20) as client:
        yield client


@pytest.fixture
def login(stack: Stack, http: httpx.AsyncClient, make_account: AccountFactory) -> Any:
    async def factory(
        roles: tuple[str, ...] = ("employee",),
        *,
        scopes: tuple[str, ...] | None = None,
        org: Org | None = None,
    ) -> Caller:
        """Default token scopes = the role's permissions, exactly as the AS grants them
        (DB permissions AND client-allowed). Pass ``scopes`` for crafted tokens."""
        account = await make_account(roles=roles, org=org)
        if scopes is None:
            granted = frozenset().union(*(ROLE_MATRIX[RoleName(r)] for r in roles))
            scopes = tuple(sorted(p.value for p in granted))
        token = stack.mint(account, scopes=scopes)
        rpc = RawMcp(http, stack.mcp_url)
        init = await rpc.initialize(token)
        assert init.status == 200
        return Caller(rpc, token, account)

    return factory


# --- discovery ---------------------------------------------------------------------------


@pytest.mark.parametrize("roles", list(DISCOVERY))
async def test_discovery_matches_matrix_exactly(login: Any, roles: tuple[str, ...]) -> None:
    caller = await login(roles)
    assert await caller.tools() == DISCOVERY[roles]


async def test_every_tool_declares_output_schema_and_annotations(login: Any) -> None:
    caller = await login(("employee", "admin"))
    listed = await caller.rpc.request("tools/list", {}, token=caller.token)
    tools = {t["name"]: t for t in listed.result["tools"]}
    assert set(tools) == ADMIN_TOOLS
    for name, tool in tools.items():
        assert tool.get("outputSchema"), name
        assert "readOnlyHint" in tool["annotations"], name
        assert tool["inputSchema"].get("additionalProperties") in (False, None), name
    assert tools["deactivate_employee"]["annotations"]["destructiveHint"] is True


# --- L2: unauthorized tools are uncallable; denials become decision events -------------


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("list_employees", {}),
        ("get_audit_logs", {}),
        ("deactivate_employee", {"employee_id": str(uuid.uuid4()), "reason": "test"}),
        ("approve_leave_request", {"request_id": str(uuid.uuid4())}),
    ],
)
async def test_employee_cannot_invoke_privileged_tools(
    login: Any, tool: str, arguments: dict[str, Any]
) -> None:
    caller = await login(("employee",))
    seen: list[Decision] = []
    unsubscribe = POLICY.subscribe(seen.append)
    try:
        result = await caller.call(tool, **arguments)
    finally:
        unsubscribe()
    message = error_text(result)
    assert "Unknown tool" in message  # identical to a nonexistent tool (no oracle)
    denial = [d for d in seen if d.subject == f"mcp.tool:{tool}"]
    assert denial and not denial[0].allowed
    assert denial[0].reason.startswith("missing_scope:")
    assert denial[0].user_id == caller.account.user_id


async def test_employee_create_attempt_writes_nothing(
    login: Any, setup_engine: AsyncEngine, org_a: Org
) -> None:
    caller = await login(("employee",))
    marker = f"Injected {uuid.uuid4().hex[:8]}"
    await caller.call(
        "create_employee",
        full_name=marker,
        department_id=str(org_a.department_id),
        designation="X",
        joining_date="2026-01-05",
    )
    async with setup_engine.connect() as conn:
        count = (
            await conn.execute(
                text("SELECT count(*) FROM employees WHERE full_name = :n"), {"n": marker}
            )
        ).scalar_one()
    assert count == 0


async def test_scope_without_db_permission_passes_l2_but_fails_l3(login: Any) -> None:
    """Token claims employee:read_all, DB does not grant it: visible, yet forbidden."""
    caller = await login(("employee",), scopes=ALL_SCOPES)
    assert "list_employees" in await caller.tools()  # L2 trusts the token's scopes...
    page = await caller.ok("list_employees", limit=100)
    # ...L3 narrows to SELF (DB grants only employee:read): nothing but the own row.
    assert [item["id"] for item in page["items"]] == [str(caller.account.employee_id)]
    other = await caller.call("get_audit_logs")  # no SELF fallback exists: forbidden
    assert error_text(other).startswith("forbidden:")


async def test_client_consent_hides_tools_even_from_admins(login: Any) -> None:
    caller = await login(("employee", "admin"), scopes=("employee:read", "leave:read"))
    assert await caller.tools() == {
        "whoami",
        "get_my_profile",
        "get_employee",
        "get_my_leaves",
        "get_user_permissions",
    }
    # Consent bounds record scope too: an admin limited to employee:read is SELF-scoped.
    colleague = await login(("employee",))
    other = await caller.call("get_employee", employee_id=str(colleague.account.employee_id))
    assert error_text(other).startswith("not_found:")
    own = await caller.ok("get_employee", employee_id=str(caller.account.employee_id))
    assert "username" not in own and "has_user_account" not in own  # SelfView tier


async def test_case_variant_tool_name_is_unknown(login: Any) -> None:
    caller = await login(("employee", "admin"))
    assert "Unknown tool" in error_text(await caller.call("GET_AUDIT_LOGS"))


# --- self-service (employee) ------------------------------------------------------------------


async def _attendance(engine: AsyncEngine, account: Account, days: int) -> None:
    async with engine.begin() as conn:
        for offset in range(days):
            day = date(2026, 3, 2) + timedelta(days=offset)
            await conn.execute(
                text(
                    "INSERT INTO attendance_records (org_id, employee_id, work_date, check_in, "
                    "check_out, status) VALUES (:o, :e, :d, :i, :x, 'present')"
                ),
                {
                    "o": account.org_id,
                    "e": account.employee_id,
                    "d": day,
                    "i": datetime(day.year, day.month, day.day, 9, tzinfo=UTC),
                    "x": datetime(day.year, day.month, day.day, 17, tzinfo=UTC),
                },
            )


async def test_self_service_flow(login: Any, setup_engine: AsyncEngine) -> None:
    me = await login(("employee",))
    profile = await me.ok("get_my_profile")
    assert profile["id"] == str(me.account.employee_id)
    assert "email" not in profile and "user_id" not in profile

    await _attendance(setup_engine, me.account, 5)
    report = await me.ok("get_my_attendance", start_date="2026-03-01", end_date="2026-03-31")
    assert report["employee_id"] == str(me.account.employee_id)
    assert len(report["records"]) == 5

    start = date.today() + timedelta(days=10)
    leave = await me.ok(
        "submit_leave_request",
        leave_type="annual",
        start_date=start.isoformat(),
        end_date=(start + timedelta(days=2)).isoformat(),
        reason="Family trip",
    )
    assert leave["status"] == "pending" and leave["days"] == 3
    assert leave["employee_id"] == str(me.account.employee_id)
    mine = await me.ok("get_my_leaves", status="pending")
    assert [item["id"] for item in mine] == [leave["id"]]

    overlap = await me.call(
        "submit_leave_request",
        leave_type="casual",
        start_date=(start + timedelta(days=1)).isoformat(),
        end_date=(start + timedelta(days=1)).isoformat(),
    )
    assert error_text(overlap).startswith("conflict:")

    perms = await me.ok("get_user_permissions")
    assert perms["user_id"] == str(me.account.user_id)


async def test_leave_quota_is_enforced(login: Any) -> None:
    me = await login(("employee",))
    start = date(date.today().year + 1, 2, 2)
    first = await me.call(
        "submit_leave_request",
        leave_type="casual",
        start_date=start.isoformat(),
        end_date=(start + timedelta(days=5)).isoformat(),
    )
    assert first.error is None and not first.result.get("isError")
    over = await me.call(
        "submit_leave_request",
        leave_type="casual",
        start_date=(start + timedelta(days=20)).isoformat(),
        end_date=(start + timedelta(days=20)).isoformat(),
    )
    assert "Not enough casual leave" in error_text(over)


async def test_employee_cannot_read_others_permissions(login: Any) -> None:
    me, other = await login(("employee",)), await login(("employee",))
    result = await me.call("get_user_permissions", user_id=str(other.account.user_id))
    assert error_text(result).startswith("forbidden:")


# --- HR operations ------------------------------------------------------------------------------


async def test_hr_employee_lifecycle(login: Any, org_a: Org) -> None:
    hr = await login(("employee", "hr"))
    created = await hr.ok(
        "create_employee",
        full_name="New Hire",
        department_id=str(org_a.department_id),
        designation="Analyst",
        joining_date="2026-04-01",
    )
    assert created["employment_status"] == "probation"
    assert created["has_user_account"] is False
    assert created["employee_code"].startswith("EMP-")

    fetched = await hr.ok("get_employee", employee_id=created["id"])
    assert fetched == created

    lead = await hr.ok(
        "create_employee",
        full_name="Team Lead",
        department_id=str(org_a.department_id),
        designation="Lead",
        joining_date="2026-01-01",
    )
    updated = await hr.ok(
        "update_employee",
        employee_id=created["id"],
        designation="Senior Analyst",
        manager_id=lead["id"],
    )
    assert updated["designation"] == "Senior Analyst"
    # Making the lead report to the new hire would create a cycle.
    cycle = await hr.call("update_employee", employee_id=lead["id"], manager_id=created["id"])
    assert error_text(cycle).startswith("conflict:")
    # Phase 7: nobody edits their own HR record through HR tooling.
    own = await hr.call(
        "update_employee", employee_id=str(hr.account.employee_id), designation="CEO"
    )
    assert error_text(own).startswith("forbidden:")
    empty = await hr.call("update_employee", employee_id=created["id"])
    assert error_text(empty).startswith("invalid_argument:")


async def test_hr_listing_and_pagination_stay_in_tenant(
    login: Any, setup_engine: AsyncEngine
) -> None:
    org = await create_org(setup_engine)
    hr = await login(("employee", "hr"), org=org)
    for _ in range(3):
        await login(("employee",), org=org)
    outsider = await login(("employee",))  # org A

    seen: list[str] = []
    cursor = None
    while True:
        page = await hr.ok("list_employees", limit=2, **({"cursor": cursor} if cursor else {}))
        seen += [item["id"] for item in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == 4 and len(set(seen)) == 4
    assert str(outsider.account.employee_id) not in seen
    cross = await hr.call("get_employee", employee_id=str(outsider.account.employee_id))
    assert error_text(cross).startswith("not_found:")
    departments = await hr.ok("list_departments")
    assert [d["name"] for d in departments] == ["General"]
    assert departments[0]["active_headcount"] == 4


async def test_hr_decides_leave_but_never_their_own(login: Any) -> None:
    hr, employee = await login(("employee", "hr")), await login(("employee",))
    start = date.today() + timedelta(days=40)
    theirs = await employee.ok(
        "submit_leave_request",
        leave_type="annual",
        start_date=start.isoformat(),
        end_date=start.isoformat(),
    )
    own = await hr.ok(
        "submit_leave_request",
        leave_type="annual",
        start_date=start.isoformat(),
        end_date=start.isoformat(),
    )
    approved = await hr.ok("approve_leave_request", request_id=theirs["id"], note="Enjoy")
    assert approved["status"] == "approved" and approved["decision_note"] == {
        "untrusted_text": "Enjoy"
    }
    again = await hr.call("reject_leave_request", request_id=theirs["id"])
    assert error_text(again).startswith("conflict:")
    self_approval = await hr.call("approve_leave_request", request_id=own["id"])
    assert error_text(self_approval).startswith("forbidden:")

    page = await hr.ok("get_all_leave_requests", status="pending", limit=100)
    assert own["id"] in {item["id"] for item in page["items"]}


async def test_hr_reads_attendance_of_colleague(login: Any, setup_engine: AsyncEngine) -> None:
    hr, employee = await login(("employee", "hr")), await login(("employee",))
    await _attendance(setup_engine, employee.account, 3)
    report = await hr.ok(
        "get_employee_attendance",
        employee_id=str(employee.account.employee_id),
        start_date="2026-03-01",
        end_date="2026-03-31",
    )
    assert len(report["records"]) == 3


# --- admin -------------------------------------------------------------------------------------


async def test_admin_audit_query_is_tenant_scoped(
    login: Any, setup_engine: AsyncEngine, org_b: Org
) -> None:
    admin = await login(("employee", "admin"))
    marker = f"test.{uuid.uuid4().hex[:8]}"
    async with setup_engine.begin() as conn:
        for org in (admin.account.org_id, org_b.id):
            await conn.execute(
                text("INSERT INTO audit_logs (org_id, action, outcome) VALUES (:o, :a, 'allowed')"),
                {"o": org, "a": marker},
            )
    page = await admin.ok("get_audit_logs", action=marker)
    assert len(page["items"]) == 1
    too_wide = await admin.call(
        "get_audit_logs",
        since=(datetime.now(UTC) - timedelta(days=60)).isoformat(),
        until=datetime.now(UTC).isoformat(),
    )
    assert error_text(too_wide).startswith("invalid_argument:")


async def test_admin_deactivation_cascades_and_never_targets_self(login: Any, stack: Stack) -> None:
    admin, target = await login(("employee", "admin")), await login(("employee",))
    result = await admin.ok(
        "deactivate_employee", employee_id=str(target.account.employee_id), reason="Left company"
    )
    assert result["employment_status"] == "inactive"
    # The target's existing MCP token is dead on its next request (R-01).
    after = await target.call("whoami")
    assert after.status == 401
    self_ = await admin.call(
        "deactivate_employee", employee_id=str(admin.account.employee_id), reason="oops"
    )
    assert error_text(self_).startswith("forbidden:")
    perms = await admin.ok("get_user_permissions", user_id=str(target.account.user_id))
    assert perms["user_id"] == str(target.account.user_id)


# --- untrusted arguments -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("get_employee", {"employee_id": "not-a-uuid"}),
        ("list_employees", {"limit": 10_000}),
        ("list_employees", {"search": "x" * 5_000}),
        ("get_my_attendance", {"start_date": "2026-01-01"}),
        (
            "submit_leave_request",
            {
                "leave_type": "annual",
                "start_date": "2030-01-01",
                "end_date": "2030-01-02",
                "employee_id": str(uuid.uuid4()),
            },
        ),
        (
            "submit_leave_request",
            {"leave_type": "sabbatical", "start_date": "2030-01-01", "end_date": "2030-01-02"},
        ),
        (
            "submit_leave_request",
            {
                "leave_type": "annual",
                "start_date": "2030-01-01",
                "end_date": "2030-01-02",
                "reason": "x" * 10_000,
            },
        ),
        (
            "create_employee",
            {
                "full_name": "A",
                "department_id": str(uuid.uuid4()),
                "designation": "B",
                "joining_date": "2026-01-01",
                "role": "admin",
            },
        ),
        (
            "create_employee",
            {
                "full_name": "A",
                "department_id": str(uuid.uuid4()),
                "designation": "B",
                "joining_date": "2026-01-01",
                "user_id": str(uuid.uuid4()),
            },
        ),
        ("list_employees", {"cursor": "%%%not-base64%%%"}),
    ],
)
async def test_invalid_arguments_are_rejected(
    login: Any, tool: str, arguments: dict[str, Any]
) -> None:
    caller = await login(("employee", "admin"))
    message = error_text(await caller.call(tool, **arguments))
    assert message, (tool, arguments)
    assert "Traceback" not in message


async def test_two_year_attendance_range_rejected(login: Any) -> None:
    me = await login(("employee",))
    result = await me.call("get_my_attendance", start_date="2024-01-01", end_date="2025-12-31")
    assert error_text(result).startswith("invalid_argument:")


async def test_structured_output_matches_declared_schema(login: Any) -> None:
    caller = await login(("employee", "admin"))
    listed = await caller.rpc.request("tools/list", {}, token=caller.token)
    schemas = {t["name"]: t["outputSchema"] for t in listed.result["tools"]}
    for tool, args in [
        ("get_my_profile", {}),
        ("list_employees", {"limit": 3}),
        ("list_departments", {}),
        ("get_user_permissions", {}),
        ("get_audit_logs", {}),
    ]:
        result = await caller.call(tool, **args)
        jsonschema.validate(result.result["structuredContent"], schemas[tool])
        assert "password" not in json.dumps(result.result).lower()


# --- business validation reaches the client as safe, coded errors -------------------------

_FUTURE = date.today() + timedelta(days=60)


@pytest.mark.parametrize(
    ("roles", "tool", "arguments", "code"),
    [
        (
            ("employee",),
            "submit_leave_request",
            {
                "leave_type": "annual",
                "start_date": str(_FUTURE),
                "end_date": str(_FUTURE - timedelta(days=1)),
            },
            "invalid_argument",
        ),
        (
            ("employee",),
            "submit_leave_request",
            {
                "leave_type": "annual",
                "start_date": str(_FUTURE),
                "end_date": str(_FUTURE + timedelta(days=40)),
            },
            "invalid_argument",
        ),
        (
            ("employee",),
            "submit_leave_request",
            {"leave_type": "annual", "start_date": "2020-01-06", "end_date": "2020-01-07"},
            "invalid_argument",
        ),
        (
            ("employee",),
            "submit_leave_request",
            {
                "leave_type": "unpaid",
                "start_date": f"{_FUTURE.year}-12-30",
                "end_date": f"{_FUTURE.year + 1}-01-02",
            },
            "invalid_argument",
        ),
        (
            ("employee", "hr"),
            "create_employee",
            {
                "full_name": "X",
                "department_id": str(uuid.uuid4()),
                "designation": "Y",
                "joining_date": "2026-01-01",
            },
            "invalid_argument",
        ),
        (
            ("employee", "hr"),
            "update_employee",
            {"employee_id": str(uuid.uuid4()), "designation": "Y"},
            "not_found",
        ),
        (
            ("employee", "hr"),
            "approve_leave_request",
            {"request_id": str(uuid.uuid4())},
            "not_found",
        ),
        (
            ("employee", "hr"),
            "get_employee_attendance",
            {
                "employee_id": str(uuid.uuid4()),
                "start_date": "2026-01-01",
                "end_date": "2026-01-31",
            },
            "not_found",
        ),
        (
            ("employee", "hr"),
            "get_department_employees",
            {"department_id": str(uuid.uuid4())},
            "not_found",
        ),
        (
            ("employee", "admin"),
            "get_audit_logs",
            {"since": "2026-02-01T00:00:00+00:00", "until": "2026-01-01T00:00:00+00:00"},
            "invalid_argument",
        ),
        (("employee", "admin"), "get_audit_logs", {"cursor": "WyJhYmMiXQ"}, "invalid_argument"),
        (
            ("employee", "hr"),
            "get_all_leave_requests",
            {"cursor": "WyJub3QtYS1kYXRlIiwieCJd"},
            "invalid_argument",
        ),
        (
            ("employee", "admin"),
            "deactivate_employee",
            {"employee_id": str(uuid.uuid4()), "reason": "gone"},
            "not_found",
        ),
    ],
)
async def test_business_errors_are_coded_and_safe(
    login: Any, roles: tuple[str, ...], tool: str, arguments: dict[str, Any], code: str
) -> None:
    caller = await login(roles)
    message = error_text(await caller.call(tool, **arguments))
    assert message.startswith(f"{code}:"), message
    assert "request_id=" in message


async def test_unknown_manager_and_double_deactivation(login: Any, org_a: Org) -> None:
    hr, admin = await login(("employee", "hr")), await login(("employee", "admin"))
    unknown_manager = await hr.call(
        "create_employee",
        full_name="X",
        department_id=str(org_a.department_id),
        designation="Y",
        joining_date="2026-01-01",
        manager_id=str(uuid.uuid4()),
    )
    assert error_text(unknown_manager).startswith("invalid_argument:")
    target = await login(("employee",))
    await admin.ok(
        "deactivate_employee", employee_id=str(target.account.employee_id), reason="left"
    )
    again = await admin.call(
        "deactivate_employee", employee_id=str(target.account.employee_id), reason="left"
    )
    assert error_text(again).startswith("conflict:")
