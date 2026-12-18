"""Record-level access matrix over real HTTP (MCP + FastAPI) against real PostgreSQL
with FORCE RLS. Every case builds a fresh world (actor, peer in the same org,
employee in another org). Every `ok` response is scanned for secrets; every
`not_found` must publish a `denied` policy decision (Phase 9 turns these into
audit rows).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from core.security import KeyRing, TokenService
from domain.policies.engine import Decision
from domain.policies.permissions import ROLE_MATRIX, RoleName
from domain.policies.registry import POLICY
from mcp_client.rpc import RawMcp, RpcResult
from tests.security.access_matrix import (
    API_MATRIX,
    RESOURCE_MATRIX,
    ROLES,
    TOOL_MATRIX,
    Actor,
    Outcome,
    Target,
)
from tests.support.accounts import Account, Org, create_account
from tests.support.live_stack import Stack

pytestmark = [pytest.mark.integration, pytest.mark.security]

FORBIDDEN_KEYS = {"password", "password_hash", "token", "access_token", "refresh_token", "secret"}


@dataclass
class World:
    actor: Account
    peer: Account
    foreign: Account
    org_a: Org
    org_b: Org
    leave: dict[str, uuid.UUID]

    def target(self, name: Target) -> Account:
        return {"self": self.actor, "peer": self.peer, "foreign": self.foreign}[name]

    def department(self, name: Target) -> uuid.UUID:
        return self.org_b.department_id if name == "foreign" else self.org_a.department_id


async def _pending_leave(engine: AsyncEngine, account: Account) -> uuid.UUID:
    start = date.today() + timedelta(days=200)
    async with engine.begin() as conn:
        return (
            await conn.execute(
                text(
                    "INSERT INTO leave_requests (org_id, employee_id, leave_type_id, start_date, "
                    "end_date, reason) VALUES (:o, :e, (SELECT id FROM leave_types WHERE "
                    "code = 'annual'), :s, :s, 'matrix') RETURNING id"
                ),
                {"o": account.org_id, "e": account.employee_id, "s": start},
            )
        ).scalar_one()


@pytest.fixture
def build_world(setup_engine: AsyncEngine, org_a: Org, org_b: Org) -> Any:
    async def build(actor: Actor) -> World:
        accounts = [
            await create_account(setup_engine, org_a, roles=ROLES[actor]),
            await create_account(setup_engine, org_a),
            await create_account(setup_engine, org_b),
        ]
        leave = {
            name: await _pending_leave(setup_engine, account)
            for name, account in zip(("self", "peer", "foreign"), accounts, strict=True)
        }
        return World(*accounts, org_a=org_a, org_b=org_b, leave=leave)

    return build


def _scopes(actor: Actor) -> tuple[str, ...]:
    granted = frozenset().union(*(ROLE_MATRIX[RoleName(r)] for r in ROLES[actor]))
    return tuple(sorted(p.value for p in granted))


def _scan(payload: Any, path: str = "$") -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            assert key.lower() not in FORBIDDEN_KEYS, f"secret-like key {path}.{key}"
            _scan(value, f"{path}.{key}")
    elif isinstance(payload, list):
        for i, value in enumerate(payload):
            _scan(value, f"{path}[{i}]")


@pytest.fixture
def decisions() -> Any:
    seen: list[Decision] = []
    unsubscribe = POLICY.subscribe(seen.append)
    yield seen
    unsubscribe()


def _assert_denial_published(seen: list[Decision], actor: Account) -> None:
    denials = [d for d in seen if d.user_id == actor.user_id and not d.allowed]
    assert any(d.reason == "not_in_scope" for d in denials), [
        (d.subject, d.reason) for d in denials
    ]


# --- MCP ---------------------------------------------------------------------------------------


def _tool_args(tool: str, world: World, target: Target) -> dict[str, Any]:
    account = world.target(target)
    employee = str(account.employee_id)
    return {
        "get_employee": {"employee_id": employee},
        "get_employee_attendance": {
            "employee_id": employee,
            "start_date": "2026-01-01",
            "end_date": "2026-01-31",
        },
        "update_employee": {"employee_id": employee, "designation": "Matrix Tester"},
        "deactivate_employee": {"employee_id": employee, "reason": "matrix case"},
        "approve_leave_request": {"request_id": str(world.leave[target])},
        "reject_leave_request": {"request_id": str(world.leave[target])},
        "get_all_leave_requests": {"employee_id": employee},
        "get_department_employees": {"department_id": str(world.department(target))},
        "get_user_permissions": {"user_id": str(account.user_id)},
    }[tool]


def _mcp_outcome(result: RpcResult) -> tuple[str, Any]:
    if result.error is not None:
        return str(result.error.get("message", "")), None
    if result.result.get("isError"):
        return " ".join(c.get("text", "") for c in result.result["content"]), None
    structured = result.result["structuredContent"]
    return "", structured.get("result", structured) if set(structured) == {"result"} else structured


MCP_CASES = [
    (tool, actor, target, outcome)
    for tool, by_actor in TOOL_MATRIX.items()
    for actor, by_target in by_actor.items()
    for target, outcome in by_target.items()
]


@pytest.fixture
async def http() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(timeout=20) as client:
        yield client


@pytest.mark.parametrize(("tool", "actor", "target", "expected"), MCP_CASES)
async def test_mcp_record_access(
    stack: Stack,
    http: httpx.AsyncClient,
    build_world: Any,
    decisions: list[Decision],
    tool: str,
    actor: Actor,
    target: Target,
    expected: Outcome,
) -> None:
    world: World = await build_world(actor)
    token = stack.mint(world.actor, scopes=_scopes(actor))
    rpc = RawMcp(http, stack.mcp_url)
    assert (await rpc.initialize(token)).status == 200
    result = await rpc.request(
        "tools/call",
        {"name": tool, "arguments": _tool_args(tool, world, target)},
        token=token,
    )
    error, payload = _mcp_outcome(result)

    if expected in ("ok", "empty"):
        assert not error, (tool, actor, target, error)
        _scan(payload)
        if expected == "empty":
            assert payload["items"] == []
        elif isinstance(payload, dict) and "items" in payload:
            assert payload["items"], "expected visible records"
    elif expected == "hidden":
        assert "Unknown tool" in error
    else:
        assert error.startswith(f"{expected}:"), (tool, actor, target, error)
        assert str(world.foreign.employee_id) not in error
        if expected == "not_found":
            _assert_denial_published(decisions, world.actor)


# --- FastAPI -------------------------------------------------------------------------------------

API_CASES = [
    (method, path, actor, target, outcome)
    for (method, path), by_actor in API_MATRIX.items()
    for actor, by_target in by_actor.items()
    for target, outcome in by_target.items()
]

_STATUS: dict[Outcome, int] = {"ok": 200, "not_found": 404, "forbidden": 403, "conflict": 409}


@pytest.mark.parametrize(("method", "path", "actor", "target", "expected"), API_CASES)
async def test_api_record_access(
    stack: Stack,
    http: httpx.AsyncClient,
    build_world: Any,
    decisions: list[Decision],
    method: str,
    path: str,
    actor: Actor,
    target: Target,
    expected: Outcome,
) -> None:
    world: World = await build_world(actor)
    token = (
        TokenService(
            KeyRing.from_keys(stack.signing_key), issuer=stack.settings.oauth_issuer, leeway_s=30
        )
        .issue_access_token(
            subject=world.actor.user_id,
            org_id=world.actor.org_id,
            token_version=0,
            audience=stack.settings.api_audience,
            ttl_s=300,
        )
        .token
    )
    url = stack.api_url + path.format(user_id=world.target(target).user_id, role="hr")
    body = {"email": f"m.{uuid.uuid4().hex[:8]}@example.com"} if method == "PATCH" else None
    response = await http.request(
        method, url, json=body, headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == _STATUS[expected], (method, path, actor, target, response.text)
    if expected == "ok":
        _scan({k: v for k, v in response.json().items() if k != "email"})
    if expected == "not_found":
        _assert_denial_published(decisions, world.actor)
        assert str(world.foreign.user_id) not in response.text


# --- MCP resource templates (Phase 8) -------------------------------------------------------------

RESOURCE_CASES = [
    (uri, actor, target, outcome)
    for uri, by_actor in RESOURCE_MATRIX.items()
    for actor, by_target in by_actor.items()
    for target, outcome in by_target.items()
]


def _resource_uri(template: str, world: World, target: Target) -> str:
    return template.format(
        employee_id=world.target(target).employee_id, department_id=world.department(target)
    )


@pytest.mark.parametrize(("template", "actor", "target", "expected"), RESOURCE_CASES)
async def test_mcp_resource_access(
    stack: Stack,
    http: httpx.AsyncClient,
    build_world: Any,
    decisions: list[Decision],
    template: str,
    actor: Actor,
    target: Target,
    expected: Outcome,
) -> None:
    world: World = await build_world(actor)
    token = stack.mint(world.actor, scopes=_scopes(actor))
    rpc = RawMcp(http, stack.mcp_url)
    assert (await rpc.initialize(token)).status == 200
    result = await rpc.request(
        "resources/read", {"uri": _resource_uri(template, world, target)}, token=token
    )
    if expected == "ok":
        assert result.error is None, (template, actor, target, result.body)
        _scan(json.loads(result.result["contents"][0]["text"]))
        return
    assert result.error is not None
    message = str(result.error.get("message", ""))
    assert str(world.foreign.employee_id) not in message.replace(
        _resource_uri(template, world, target), ""
    )
    if expected == "not_found":
        assert message.startswith("not_found:"), message
        _assert_denial_published(decisions, world.actor)
    else:  # hidden: the component gate denied; indistinguishable from a missing resource
        assert "not found" in message.lower() and "request_id" not in message, message
