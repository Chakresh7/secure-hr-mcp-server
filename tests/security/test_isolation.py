"""Tenant isolation at the database (L5) and edge cases of the record scopes."""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from database.models import TENANT_TABLES
from database.session import set_tenant_context
from domain.pagination import encode_cursor
from mcp_client.rpc import RawMcp
from tests.security.test_access_matrix import _scopes
from tests.support.accounts import Account, Org, create_account
from tests.support.live_stack import Stack
from tests.support.sql import as_role, scalar

pytestmark = [pytest.mark.integration, pytest.mark.security]


# --- L5: RLS as an independent backstop ------------------------------------------------------


async def test_rls_policies_enabled_and_forced_everywhere(db: AsyncConnection) -> None:
    rows = (
        await db.execute(
            text(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relname = ANY(:t)"
            ),
            {"t": [*TENANT_TABLES, "audit_logs", "user_roles"]},
        )
    ).all()
    assert {r.relname for r in rows} == {*TENANT_TABLES, "audit_logs", "user_roles"}
    assert all(r.relrowsecurity and r.relforcerowsecurity for r in rows)


async def test_unscoped_query_cannot_cross_tenants(
    app_engine: AsyncEngine, setup_engine: AsyncEngine, org_a: Org, org_b: Org
) -> None:
    """Simulates a repository bug that forgot every filter: RLS still isolates."""
    foreign = await create_account(setup_engine, org_b)
    async with app_engine.connect() as conn, conn.begin():
        await set_tenant_context(conn, org_id=org_a.id)
        for table in ("users", "employees", "departments", "leave_requests", "user_roles"):
            column = "user_id" if table == "user_roles" else "org_id"
            value = foreign.user_id if table == "user_roles" else org_b.id
            leaked = await scalar(
                conn, f"SELECT count(*) FROM {table} WHERE {column} = :v", {"v": value}
            )
            assert leaked == 0, table


async def test_no_tenant_context_fails_closed(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as conn:
        for table in (*TENANT_TABLES, "audit_logs", "user_roles"):
            assert await scalar(conn, f"SELECT count(*) FROM {table}") == 0, table


async def test_cross_tenant_writes_are_rejected_by_rls(
    db: AsyncConnection, org_a: Org, org_b: Org
) -> None:
    await as_role(db, "hr_app")
    await set_tenant_context(db, org_id=org_a.id)
    with pytest.raises(Exception, match="row-level security"):
        async with db.begin_nested():
            await db.execute(
                text("INSERT INTO departments (org_id, name) VALUES (:o, 'Sneaky')"),
                {"o": org_b.id},
            )
    moved = await db.execute(
        text("UPDATE employees SET designation = 'x' WHERE org_id = :o"), {"o": org_b.id}
    )
    assert moved.rowcount == 0  # type: ignore[attr-defined]


async def test_user_roles_of_other_tenants_are_invisible(
    app_engine: AsyncEngine, setup_engine: AsyncEngine, org_a: Org, org_b: Org
) -> None:
    foreign_admin = await create_account(setup_engine, org_b, roles=("employee", "admin"))
    async with app_engine.connect() as conn, conn.begin():
        await set_tenant_context(conn, org_id=org_a.id)
        rows = await scalar(
            conn, "SELECT count(*) FROM user_roles WHERE user_id = :u", {"u": foreign_admin.user_id}
        )
    assert rows == 0


# --- audit: unattributed rows ------------------------------------------------------------------


async def _mcp(stack: Stack, http: httpx.AsyncClient, account: Account, actor: str) -> Any:
    token = stack.mint(account, scopes=_scopes(actor))  # type: ignore[arg-type]
    rpc = RawMcp(http, stack.mcp_url)
    assert (await rpc.initialize(token)).status == 200
    return rpc, token


async def test_unattributed_audit_rows(stack: Stack, setup_engine: AsyncEngine, org_a: Org) -> None:
    """Pre-auth events (org_id NULL) are never visible to any tenant admin."""
    admin = await create_account(setup_engine, org_a, roles=("employee", "admin"))
    marker = f"preauth.{uuid.uuid4().hex[:8]}"
    async with setup_engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO audit_logs (org_id, action, outcome) VALUES (NULL, :a, 'denied')"),
            {"a": marker},
        )
    async with httpx.AsyncClient(timeout=20) as http:
        rpc, token = await _mcp(stack, http, admin, "admin")
        result = await rpc.request(
            "tools/call", {"name": "get_audit_logs", "arguments": {"action": marker}}, token=token
        )
    assert result.result["structuredContent"]["items"] == []


# --- scope edge cases ----------------------------------------------------------------------------


async def test_crafted_cursor_cannot_reveal_other_tenant(
    stack: Stack, setup_engine: AsyncEngine, org_a: Org, org_b: Org
) -> None:
    hr = await create_account(setup_engine, org_a, roles=("employee", "hr"))
    foreign = await create_account(setup_engine, org_b)
    # Attack: position the cursor using the OTHER tenant's real row values, then also
    # start from the very beginning; neither may ever surface the foreign row.
    crafted = encode_cursor([f"Test {foreign.username}", str(foreign.employee_id)])
    cursor = encode_cursor(["!", str(uuid.UUID(int=0))])
    async with httpx.AsyncClient(timeout=20) as http:
        rpc, token = await _mcp(stack, http, hr, "hr")
        seen: set[str] = set()
        while True:
            result = await rpc.request(
                "tools/call",
                {"name": "list_employees", "arguments": {"limit": 100, "cursor": cursor}},
                token=token,
            )
            page = result.result["structuredContent"]
            seen |= {item["id"] for item in page["items"]}
            if not page["next_cursor"]:
                break
            cursor = page["next_cursor"]
        positioned = await rpc.request(
            "tools/call",
            {"name": "list_employees", "arguments": {"limit": 100, "cursor": crafted}},
            token=token,
        )
    assert str(foreign.employee_id) not in seen
    assert str(hr.employee_id) in seen
    assert str(foreign.employee_id) not in str(positioned.body)
    assert not positioned.result.get("isError")


async def test_deactivation_cascades_to_api_and_mcp_sessions(
    stack: Stack, setup_engine: AsyncEngine, org_a: Org
) -> None:
    """R-01: deactivation kills the target's API login, refresh token and MCP access."""
    admin = await create_account(setup_engine, org_a, roles=("employee", "admin"))
    target = await create_account(setup_engine, org_a)
    async with httpx.AsyncClient(timeout=20) as http:
        login = await http.post(
            f"{stack.api_url}/api/v1/auth/login",
            json={"username": target.username, "password": target.password},
        )
        api_tokens = login.json()
        target_rpc, target_token = await _mcp(stack, http, target, "employee")

        admin_rpc, admin_token = await _mcp(stack, http, admin, "admin")
        done = await admin_rpc.request(
            "tools/call",
            {
                "name": "deactivate_employee",
                "arguments": {"employee_id": str(target.employee_id), "reason": "left"},
            },
            token=admin_token,
        )
        assert done.result["structuredContent"]["result"]["employment_status"] == "inactive"

        me = await http.get(
            f"{stack.api_url}/api/v1/auth/me",
            headers={"Authorization": f"Bearer {api_tokens['access_token']}"},
        )
        refresh = await http.post(
            f"{stack.api_url}/api/v1/auth/refresh",
            json={"refresh_token": api_tokens["refresh_token"]},
        )
        mcp_call = await target_rpc.request(
            "tools/call", {"name": "whoami", "arguments": {}}, token=target_token
        )
    assert (me.status_code, refresh.status_code, mcp_call.status) == (401, 401, 401)


# --- L6: view tiers expose exactly their field sets ---------------------------------------------

SELF_FIELDS = {
    "id",
    "employee_code",
    "full_name",
    "department_id",
    "department_name",
    "designation",
    "manager_id",
    "joining_date",
    "employment_status",
}
HR_FIELDS = SELF_FIELDS | {"has_user_account"}
ADMIN_FIELDS = HR_FIELDS | {"username", "account_active"}


@pytest.mark.parametrize(
    ("actor", "target", "fields"),
    [
        ("employee", "self", SELF_FIELDS),
        ("hr", "peer", HR_FIELDS),
        ("admin", "peer", ADMIN_FIELDS),
    ],
)
async def test_view_tiers(
    stack: Stack, setup_engine: AsyncEngine, org_a: Org, actor: str, target: str, fields: set[str]
) -> None:
    roles = {"employee": ("employee",), "hr": ("employee", "hr"), "admin": ("employee", "admin")}
    caller = await create_account(setup_engine, org_a, roles=roles[actor])
    other = await create_account(setup_engine, org_a)
    subject = caller if target == "self" else other
    async with httpx.AsyncClient(timeout=20) as http:
        rpc, token = await _mcp(stack, http, caller, actor)
        result = await rpc.request(
            "tools/call",
            {"name": "get_employee", "arguments": {"employee_id": str(subject.employee_id)}},
            token=token,
        )
    view = result.result["structuredContent"]["result"]
    assert set(view) == fields
    assert "email" not in view and "user_id" not in view
