"""Phase 9: audit trail and HTTP hardening, end to end.

MCP calls go over real HTTP to the live stack; API calls go through the real ASGI
app. Audit rows are inspected directly in the database (superuser engine).
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.engine import RowMapping
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.main import create_app
from core.config import Settings
from domain.policies.permissions import ROLE_MATRIX, RoleName
from mcp_client.rpc import RawMcp, RpcResult
from tests.support.accounts import Account, Org
from tests.support.app_fixtures import AccountFactory, bearer, login
from tests.support.live_stack import Stack

pytestmark = [pytest.mark.integration, pytest.mark.security]


# --- helpers -----------------------------------------------------------------------------


async def audit_rows(
    engine: AsyncEngine, where: str, params: dict[str, Any], *, expect: int = 1
) -> list[RowMapping]:
    """Rows matching ``where``, waiting briefly: transport-level rows are written
    after the response has been sent."""
    rows: list[RowMapping] = []
    for _ in range(50):
        async with engine.connect() as conn:
            rows = list(
                (
                    await conn.execute(
                        text(f"SELECT * FROM audit_logs WHERE {where} ORDER BY id"), params
                    )
                ).mappings()
            )
        if len(rows) >= expect:
            return rows
        await asyncio.sleep(0.1)
    return rows


class Caller:
    def __init__(self, rpc: RawMcp, token: str, account: Account) -> None:
        self.rpc, self.token, self.account = rpc, token, account

    async def call(self, name: str, **arguments: Any) -> RpcResult:
        return await self.rpc.request(
            "tools/call", {"name": name, "arguments": arguments}, token=self.token
        )

    async def rows(self, engine: AsyncEngine, action: str, expect: int = 1) -> list[RowMapping]:
        return await audit_rows(
            engine,
            "user_id = :u AND action = :a",
            {"u": self.account.user_id, "a": action},
            expect=expect,
        )


def text_of(result: RpcResult) -> str:
    if result.error is not None:
        return str(result.error.get("message", ""))
    return " ".join(c.get("text", "") for c in result.result.get("content", []))


def structured(result: RpcResult) -> Any:
    assert result.status == 200 and not result.result.get("isError"), result.body
    data = result.result["structuredContent"]
    return data.get("result", data) if set(data) == {"result"} else data


@pytest.fixture
async def http() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(timeout=20) as client:
        yield client


@pytest.fixture
def mcp_login(stack: Stack, http: httpx.AsyncClient, make_account: AccountFactory) -> Any:
    async def factory(roles: tuple[str, ...] = ("employee",), *, org: Org | None = None) -> Caller:
        account = await make_account(roles=roles, org=org)
        granted = frozenset().union(*(ROLE_MATRIX[RoleName(r)] for r in roles))
        token = stack.mint(account, scopes=tuple(sorted(p.value for p in granted)))
        rpc = RawMcp(http, stack.mcp_url)
        assert (await rpc.initialize(token)).status == 200
        return Caller(rpc, token, account)

    return factory


def _leave_dates(offset: int = 40) -> dict[str, str]:
    start = date.today() + timedelta(days=offset)
    return {"start_date": start.isoformat(), "end_date": (start + timedelta(days=1)).isoformat()}


# --- MCP: one row per call, with the right outcome ---------------------------------------------


async def test_allowed_tool_call_is_attributed(mcp_login: Any, setup_engine: AsyncEngine) -> None:
    caller = await mcp_login(("employee",))
    assert (await caller.call("get_my_profile")).status == 200
    (row,) = await caller.rows(setup_engine, "mcp.tool.get_my_profile")
    assert row["outcome"] == "allowed" and row["reason"] is None
    assert row["org_id"] == caller.account.org_id
    assert row["client_id"] == "hr-mcp-cli"
    assert len(row["request_id"]) == 32
    assert str(row["client_ip"]) == "127.0.0.1"
    assert row["user_agent"]
    assert row["metadata"]["arguments"] == {}
    # The decision trail: every policy check the call passed.
    assert row["metadata"]["decisions"] and all(d["allowed"] for d in row["metadata"]["decisions"])


async def test_gated_tool_is_audited_as_denied_with_missing_scope(
    mcp_login: Any, setup_engine: AsyncEngine
) -> None:
    caller = await mcp_login(("employee",))
    result = await caller.call("list_employees")
    assert "Unknown tool" in text_of(result)  # no existence oracle for the client
    (row,) = await caller.rows(setup_engine, "mcp.tool.list_employees")
    assert row["outcome"] == "denied"
    assert row["reason"] == "missing_scope:employee:read_all"


async def test_cross_tenant_read_is_not_found_to_client_but_denied_in_audit(
    mcp_login: Any, make_account: AccountFactory, org_b: Org, setup_engine: AsyncEngine
) -> None:
    hr = await mcp_login(("employee", "hr"))
    foreign = await make_account(org=org_b)
    result = await hr.call("get_employee", employee_id=str(foreign.employee_id))
    assert text_of(result).startswith("not_found:")
    (row,) = await hr.rows(setup_engine, "mcp.tool.get_employee")
    assert row["outcome"] == "denied"
    assert row["org_id"] == hr.account.org_id  # recorded in the CALLER's tenant
    assert row["metadata"]["arguments"]["employee_id"] == str(foreign.employee_id)


async def test_mutation_writes_intent_then_outcome_and_never_free_text(
    mcp_login: Any, setup_engine: AsyncEngine
) -> None:
    caller = await mcp_login(("employee",))
    marker = f"MARKER-{uuid.uuid4().hex} my medical details"
    result = await caller.call(
        "submit_leave_request", leave_type="sick", reason=marker, **_leave_dates()
    )
    leave = structured(result)
    assert leave["reason"] == {"untrusted_text": marker}  # wrapped for the LLM
    attempted, final = await caller.rows(setup_engine, "mcp.tool.submit_leave_request", expect=2)
    assert (attempted["outcome"], final["outcome"]) == ("attempted", "allowed")
    assert attempted["request_id"] == final["request_id"]
    arguments = final["metadata"]["arguments"]
    assert arguments["reason"] == "[redacted]" and arguments["leave_type"] == "sick"
    assert marker not in json.dumps([dict(attempted), dict(final)], default=str)


async def test_denied_mutation_rolls_back_but_its_audit_rows_persist(
    mcp_login: Any, setup_engine: AsyncEngine
) -> None:
    hr = await mcp_login(("employee", "hr"))
    own = structured(await hr.call("submit_leave_request", leave_type="annual", **_leave_dates(50)))
    result = await hr.call("approve_leave_request", request_id=own["id"])
    assert text_of(result).startswith("forbidden:")
    attempted, final = await hr.rows(setup_engine, "mcp.tool.approve_leave_request", expect=2)
    assert (attempted["outcome"], final["outcome"]) == ("attempted", "denied")
    assert final["reason"] == "self_approval"
    async with setup_engine.connect() as conn:
        status = await conn.scalar(
            text("SELECT status::text FROM leave_requests WHERE id = :id"), {"id": own["id"]}
        )
    assert status == "pending"


async def test_failed_mutation_is_audited_as_error(
    mcp_login: Any, setup_engine: AsyncEngine
) -> None:
    caller = await mcp_login(("employee",))
    start = date.today() + timedelta(days=60)
    result = await caller.call(
        "submit_leave_request",
        leave_type="annual",
        start_date=start.isoformat(),
        end_date=(start - timedelta(days=3)).isoformat(),
    )
    assert text_of(result).startswith("invalid_argument:")
    _, final = await caller.rows(setup_engine, "mcp.tool.submit_leave_request", expect=2)
    assert final["outcome"] == "error"


async def test_resource_reads_and_prompt_denials_are_audited(
    mcp_login: Any, setup_engine: AsyncEngine
) -> None:
    caller = await mcp_login(("employee",))
    read = await caller.rpc.request(
        "resources/read", {"uri": "hr://me/profile"}, token=caller.token
    )
    assert read.status == 200 and read.error is None
    (row,) = await caller.rows(setup_engine, "mcp.resource.read")
    assert row["outcome"] == "allowed" and row["metadata"]["uri"] == "hr://me/profile"

    prompt = await caller.rpc.request(
        "prompts/get", {"name": "hr_assistant", "arguments": {}}, token=caller.token
    )
    assert prompt.error is not None
    (row,) = await caller.rows(setup_engine, "mcp.prompt.hr_assistant")
    assert row["outcome"] == "denied"
    assert row["reason"] == "missing_scope:employee:read_all"


async def test_get_audit_logs_is_self_audited_and_org_scoped(
    mcp_login: Any, make_account: AccountFactory, org_b: Org, setup_engine: AsyncEngine
) -> None:
    admin = await mcp_login(("employee", "admin"))
    stranger = await mcp_login(("employee",), org=org_b)
    assert (await stranger.call("whoami")).status == 200
    await stranger.rows(setup_engine, "mcp.tool.whoami")

    first = structured(await admin.call("get_audit_logs", user_id=str(admin.account.user_id)))
    assert first["items"] == [] or all(
        i["user_id"] == str(admin.account.user_id) for i in first["items"]
    )
    second = structured(await admin.call("get_audit_logs", user_id=str(admin.account.user_id)))
    assert "mcp.tool.get_audit_logs" in {i["action"] for i in second["items"]}
    foreign = structured(await admin.call("get_audit_logs", user_id=str(stranger.account.user_id)))
    assert foreign["items"] == []  # RLS + filter: another org's rows do not exist here


async def test_audit_query_rate_limit_is_enforced_and_audited(
    mcp_login: Any, setup_engine: AsyncEngine
) -> None:
    admin = await mcp_login(("employee", "admin"))
    for _ in range(5):
        assert not (await admin.call("get_audit_logs")).result.get("isError")
    refused = text_of(await admin.call("get_audit_logs"))
    assert refused.startswith("rate_limited:") and "retry_after=" in refused
    rows = await admin.rows(setup_engine, "mcp.tool.get_audit_logs", expect=6)
    assert rows[-1]["outcome"] == "denied" and rows[-1]["reason"] == "mcp_audit_query"


# --- MCP transport-level refusals ----------------------------------------------------------------


def _ua() -> str:
    return f"audit-test/{uuid.uuid4().hex}"


async def _preauth_row(engine: AsyncEngine, ua: str) -> RowMapping:
    (row,) = await audit_rows(engine, "user_agent = :ua", {"ua": ua})
    assert row["action"] == "mcp.auth.rejected"
    assert row["org_id"] is None and row["user_id"] is None
    return row


_PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
_ACCEPT = "application/json, text/event-stream"


@pytest.mark.parametrize(
    ("authorization", "reason"),
    [(None, "missing_token"), ("Bearer not-a-jwt", "invalid_token")],
)
async def test_unauthenticated_mcp_requests_are_audited_without_the_token(
    stack: Stack,
    http: httpx.AsyncClient,
    setup_engine: AsyncEngine,
    authorization: str | None,
    reason: str,
) -> None:
    ua = _ua()
    headers = {"User-Agent": ua, "Accept": _ACCEPT}
    if authorization:
        headers["Authorization"] = authorization
    response = await http.post(stack.mcp_url, json=_PING, headers=headers)
    assert response.status_code == 401
    row = await _preauth_row(setup_engine, ua)
    assert (row["outcome"], row["reason"]) == ("denied", reason)
    assert "not-a-jwt" not in json.dumps(dict(row), default=str)


async def test_foreign_origin_is_refused_and_audited(
    stack: Stack, http: httpx.AsyncClient, setup_engine: AsyncEngine
) -> None:
    ua = _ua()
    response = await http.post(
        stack.mcp_url,
        json=_PING,
        headers={"User-Agent": ua, "Origin": "https://evil.example", "Accept": _ACCEPT},
    )
    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers
    row = await _preauth_row(setup_engine, ua)
    assert (row["outcome"], row["reason"]) == ("denied", "origin_rejected")


async def test_unknown_host_is_refused_and_audited(
    stack: Stack, http: httpx.AsyncClient, setup_engine: AsyncEngine
) -> None:
    ua = _ua()
    response = await http.post(
        stack.mcp_url,
        json=_PING,
        headers={"User-Agent": ua, "Host": "rebind.evil.example", "Accept": _ACCEPT},
    )
    assert response.status_code == 421
    row = await _preauth_row(setup_engine, ua)
    assert (row["outcome"], row["reason"]) == ("denied", "host_rejected")


async def test_oversized_mcp_body_is_refused(
    stack: Stack, http: httpx.AsyncClient, setup_engine: AsyncEngine
) -> None:
    """The server answers 413 from Content-Length WITHOUT reading the body and closes
    the connection; a client still uploading may see the reset instead of the 413
    (the 413 body itself is asserted in-process by the API body-limit test)."""
    ua = _ua()
    try:
        response = await http.post(
            stack.mcp_url,
            content=b"{" + b" " * (300 * 1024) + b"}",
            headers={"User-Agent": ua, "Content-Type": "application/json", "Accept": _ACCEPT},
        )
        assert response.status_code == 413
    except (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError):
        pass
    row = await _preauth_row(setup_engine, ua)
    assert row["reason"] == "payload_too_large"
    assert row["metadata"]["status"] == 413


async def test_mcp_responses_carry_security_headers(stack: Stack, http: httpx.AsyncClient) -> None:
    response = await http.post(stack.mcp_url, json=_PING, headers={"Accept": _ACCEPT})
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "strict-transport-security" not in response.headers  # http in tests


# --- API: authentication events --------------------------------------------------------------


async def _api_row(engine: AsyncEngine, ua: str) -> RowMapping:
    (row,) = await audit_rows(engine, "user_agent = :ua", {"ua": ua})
    return row


async def test_failed_login_for_known_user_is_attributed_without_secrets(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    account = await make_account()
    ua = _ua()
    response = await client.post(
        "/api/v1/auth/login",
        json={
            "username": account.username,
            "password": "Wrong-Passphrase-123",  # pragma: allowlist secret
        },
        headers={"User-Agent": ua},
    )
    assert response.status_code == 401
    row = await _api_row(setup_engine, ua)
    assert row["action"] == "api.POST /api/v1/auth/login"
    assert (row["outcome"], row["reason"]) == ("denied", "wrong_password")
    assert (row["user_id"], row["org_id"]) == (account.user_id, account.org_id)
    assert len(row["metadata"]["login_fp"]) == 32
    dumped = json.dumps(dict(row), default=str)
    assert "Wrong-Passphrase-123" not in dumped and account.username not in dumped


async def test_failed_login_for_unknown_user_stores_only_a_fingerprint(
    client: httpx.AsyncClient, setup_engine: AsyncEngine
) -> None:
    ua = _ua()
    typed = f"Pasted-Password-{uuid.uuid4().hex}"  # users paste passwords here
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": typed, "password": "whatever-123456"},  # pragma: allowlist secret
        headers={"User-Agent": ua},
    )
    assert response.status_code == 401
    row = await _api_row(setup_engine, ua)
    assert (row["outcome"], row["reason"]) == ("denied", "unknown_user")
    assert row["user_id"] is None and row["org_id"] is None
    assert typed not in json.dumps(dict(row), default=str)


async def test_successful_login_and_refresh_reuse_are_audited(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    account = await make_account()
    ua = _ua()
    response = await client.post(
        "/api/v1/auth/login",
        json={"username": account.username, "password": account.password},
        headers={"User-Agent": ua},
    )
    assert response.status_code == 200
    refresh = response.json()["refresh_token"]
    for _ in range(2):  # the second presentation is a reuse (theft signal)
        await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": refresh}, headers={"User-Agent": ua}
        )
    login_row, rotated, reused = await audit_rows(
        setup_engine, "user_agent = :ua", {"ua": ua}, expect=3
    )
    assert (login_row["outcome"], login_row["user_id"]) == ("allowed", account.user_id)
    assert rotated["outcome"] == "allowed"
    assert (reused["outcome"], reused["reason"]) == ("denied", "reuse_detected")
    assert reused["user_id"] == account.user_id
    dumped = json.dumps([dict(r) for r in (login_row, rotated, reused)], default=str)
    assert refresh not in dumped and response.json()["access_token"] not in dumped


async def test_role_change_is_audited_with_its_target(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    admin = await make_account(roles=("employee", "admin"))
    target = await make_account()
    token = (await login(client, admin))["access_token"]
    ua = _ua()
    response = await client.put(
        f"/api/v1/admin/users/{target.user_id}/roles/hr",
        headers={**bearer(token), "User-Agent": ua},
    )
    assert response.status_code == 200, response.text
    row = await _api_row(setup_engine, ua)
    assert row["action"] == "api.PUT /api/v1/admin/users/{user_id}/roles/{role}"
    assert (row["outcome"], row["user_id"]) == ("allowed", admin.user_id)
    assert row["resource_id"] == str(target.user_id)


# --- API: audit query endpoint -------------------------------------------------------------------


async def test_admin_audit_endpoint_is_org_scoped_and_bounded(
    client: httpx.AsyncClient, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    admin = await make_account(roles=("employee", "admin"))
    headers = bearer((await login(client, admin))["access_token"])
    page = await client.get(
        "/api/v1/admin/audit-logs", params={"user_id": str(admin.user_id)}, headers=headers
    )
    assert page.status_code == 200
    assert {i["action"] for i in page.json()["items"]} <= {"api.POST /api/v1/auth/login"}
    now = datetime.now(UTC)
    too_wide = await client.get(
        "/api/v1/admin/audit-logs",
        params={"since": (now - timedelta(days=40)).isoformat(), "until": now.isoformat()},
        headers=headers,
    )
    assert too_wide.status_code == 422 and too_wide.json()["code"] == "invalid_argument"


@pytest.mark.parametrize("roles", [("employee",), ("employee", "hr")])
async def test_audit_endpoint_forbidden_without_audit_read(
    client: httpx.AsyncClient, make_account: AccountFactory, roles: tuple[str, ...]
) -> None:
    account = await make_account(roles=roles)
    headers = bearer((await login(client, account))["access_token"])
    response = await client.get("/api/v1/admin/audit-logs", headers=headers)
    assert response.status_code == 403


# --- API: HTTP hardening -------------------------------------------------------------------------


async def test_api_security_headers(client: httpx.AsyncClient) -> None:
    response = await client.get("/healthz")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in response.headers
    page = await client.get("/oauth/authorize", params={"client_id": "nope"})
    assert page.headers["content-type"].startswith("text/html")
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]


async def test_hsts_when_served_over_https(api_settings: Settings) -> None:
    app = create_app(api_settings.model_copy(update={"oauth_issuer": "https://auth.example"}))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://auth.example") as http:
        response = await http.get("/healthz")
    assert response.headers["strict-transport-security"].startswith("max-age=31536000")


async def test_api_body_limit_announced_and_streamed(
    client: httpx.AsyncClient, setup_engine: AsyncEngine
) -> None:
    ua = _ua()
    big = b'{"username": "' + b"a" * (100 * 1024) + b'", "password": "x"}'
    announced = await client.post(
        "/api/v1/auth/login",
        content=big,
        headers={"Content-Type": "application/json", "User-Agent": ua},
    )
    assert announced.status_code == 413
    assert announced.json()["code"] == "payload_too_large"

    async def chunks() -> AsyncIterator[bytes]:
        for i in range(0, len(big), 8192):
            yield big[i : i + 8192]

    streamed = await client.post(
        "/api/v1/auth/login", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert streamed.status_code == 413
    row = await _api_row(setup_engine, ua)
    assert (row["outcome"], row["reason"]) == ("error", "payload_too_large")


async def test_cors_allows_only_listed_origins(api_settings: Settings) -> None:
    app = create_app(
        api_settings.model_copy(update={"cors_allowed_origins": ["https://good.example"]})
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api") as http:
        evil = await http.get("/healthz", headers={"Origin": "https://evil.example"})
        good = await http.get("/healthz", headers={"Origin": "https://good.example"})
        preflight = await http.options(
            "/api/v1/auth/me",
            headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
        )
    assert "access-control-allow-origin" not in evil.headers
    assert good.headers["access-control-allow-origin"] == "https://good.example"
    assert "access-control-allow-origin" not in preflight.headers


async def test_internal_error_is_generic_logged_and_audited(
    app: FastAPI, setup_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    async def boom() -> None:
        raise RuntimeError("internal-detail-do-not-leak")

    app.add_api_route("/api/v1/test-boom", boom, methods=["GET"])
    ua = _ua()
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://api") as http:
        response = await http.get("/api/v1/test-boom", headers={"User-Agent": ua})
    assert response.status_code == 500
    body = response.json()
    assert body["code"] == "internal" and body["detail"] == "Internal error."
    assert body["request_id"]
    assert "internal-detail" not in response.text and "Traceback" not in response.text
    assert any(
        r.exc_info and "internal-detail-do-not-leak" in str(r.exc_info[1]) for r in caplog.records
    )
    row = await _api_row(setup_engine, ua)
    assert (row["outcome"], row["reason"]) == ("error", "unhandled_exception")


# --- database: append-only --------------------------------------------------------------------


async def test_audit_rows_are_append_only_even_for_a_superuser(setup_engine: AsyncEngine) -> None:
    """Grants deny UPDATE/DELETE to hr_app (tests/integration/test_db_security.py);
    the 0009 trigger also stops the owner and superusers."""
    action = f"test.append_only.{uuid.uuid4().hex}"
    async with setup_engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO audit_logs (action, outcome) VALUES (:a, 'allowed')"), {"a": action}
        )
    for statement in (
        "UPDATE audit_logs SET reason = 'tampered' WHERE action = :a",
        "DELETE FROM audit_logs WHERE action = :a",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            async with setup_engine.begin() as conn:
                await conn.execute(text(statement), {"a": action})
    rows = await audit_rows(setup_engine, "action = :a", {"a": action})
    assert rows[0]["reason"] is None
