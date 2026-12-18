"""MCP resource server authentication (L0 + L1) over real HTTP, against the live AS.

Proves revision R5-1: the three JWTVerifier gaps are closed, identity is resolved
per request from the database, and client consent (scopes) bounds permissions.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from domain.policies.permissions import ROLE_MATRIX, Permission, RoleName
from mcp_client.rpc import RawMcp
from tests.support.accounts import set_active
from tests.support.app_fixtures import AccountFactory
from tests.support.live_stack import Stack

pytestmark = [pytest.mark.integration, pytest.mark.security]


async def _whoami(rpc: RawMcp, token: str) -> dict[str, Any]:
    init = await rpc.initialize(token)
    assert init.status == 200, init.body
    result = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token=token)
    assert result.status == 200, result.body
    structured: dict[str, Any] = result.result["structuredContent"]
    return structured


# --- discovery -------------------------------------------------------------------------------


async def test_unauthenticated_request_points_to_protected_resource_metadata(
    rpc: RawMcp, stack: Stack
) -> None:
    response = await rpc.initialize(token=None)  # type: ignore[arg-type]
    assert response.status == 401
    assert "resource_metadata=" in response.headers["www-authenticate"]
    async with httpx.AsyncClient() as http:
        prm = (
            await http.get(
                stack.mcp_url.replace("/mcp", "/.well-known/oauth-protected-resource/mcp")
            )
        ).json()
    assert prm["resource"].rstrip("/") == stack.mcp_url
    assert [s.rstrip("/") for s in prm["authorization_servers"]] == [stack.api_url]


# --- effective permissions = DB permissions intersected with token scopes (ADR-04) ----


async def test_whoami_returns_db_identity_and_permissions(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    token = stack.mint(hr, scopes=tuple(p.value for p in Permission))
    me = await _whoami(rpc, token)
    expected = ROLE_MATRIX[RoleName.EMPLOYEE] | ROLE_MATRIX[RoleName.HR]
    assert set(me["effective_permissions"]) == {p.value for p in expected}
    assert me["user_id"] == str(hr.user_id)
    assert me["employee_id"] == str(hr.employee_id)
    assert me["client_id"] == "hr-mcp-cli"


async def test_client_consent_limits_permissions(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    me = await _whoami(rpc, stack.mint(hr, scopes=("employee:read",)))
    assert me["effective_permissions"] == ["employee:read"]


async def test_token_scopes_never_add_permissions(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory
) -> None:
    employee = await make_account()
    me = await _whoami(rpc, stack.mint(employee, scopes=("audit:read", "leave:read")))
    assert me["effective_permissions"] == ["leave:read"]


# --- L0: forged / misdirected tokens, including the three JWTVerifier gaps ---------------------


def _cases(stack: Stack, account: Any) -> dict[str, str]:
    now = int(time.time())
    attacker = ec.generate_private_key(ec.SECP256R1())
    return {
        # The G5.5 gaps, closed by HrTokenVerifier:
        "gap_no_exp": stack.sign(stack.claims(account, exp=None)),
        "gap_multi_audience": stack.sign(stack.claims(account, aud=[stack.mcp_url, "hr-api"])),
        "gap_wrong_typ": stack.sign(stack.claims(account), typ="JWT"),
        "gap_missing_jti": stack.sign(stack.claims(account, jti=None)),
        "gap_missing_sub": stack.sign(stack.claims(account, sub=None)),
        # MCP-specific requirements:
        "missing_client_id": stack.sign(stack.claims(account, client_id=None)),
        "missing_scope": stack.sign(stack.claims(account, scope=None)),
        # Classic attacks:
        "api_token_replayed_at_mcp": stack.sign(stack.claims(account, aud="hr-api")),
        "wrong_issuer": stack.sign(stack.claims(account, iss="https://evil.example")),
        "expired": stack.sign(stack.claims(account, iat=now - 900, exp=now - 120)),
        "unknown_kid": stack.sign(stack.claims(account), kid="unknown"),
        "jku_header": stack.sign(stack.claims(account), jku="https://evil.example/jwks"),
        "attacker_key_known_kid": stack.sign(stack.claims(account), key=attacker),
        "forged_org": stack.sign(stack.claims(account, org=str(uuid.uuid4()))),
        "stale_version": stack.sign(stack.claims(account, ver=3)),
        "unknown_client": stack.sign(stack.claims(account, client_id="not-registered")),
    }


CASE_NAMES = [
    "gap_no_exp",
    "gap_multi_audience",
    "gap_wrong_typ",
    "gap_missing_jti",
    "gap_missing_sub",
    "missing_client_id",
    "missing_scope",
    "api_token_replayed_at_mcp",
    "wrong_issuer",
    "expired",
    "unknown_kid",
    "jku_header",
    "attacker_key_known_kid",
    "forged_org",
    "stale_version",
    "unknown_client",
]


@pytest.mark.parametrize("case", CASE_NAMES)
async def test_invalid_tokens_rejected_at_http_layer(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory, case: str
) -> None:
    account = await make_account()
    response = await rpc.initialize(_cases(stack, account)[case])
    assert response.status == 401, case
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


async def test_real_api_login_token_is_rejected_by_mcp(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory
) -> None:
    account = await make_account()
    async with httpx.AsyncClient() as http:
        login = await http.post(
            f"{stack.api_url}/api/v1/auth/login",
            json={"username": account.username, "password": account.password},
        )
    assert (await rpc.initialize(login.json()["access_token"])).status == 401


# --- L1: database state is checked on every request ---------------------------------------


async def test_disabled_user_and_inactive_client(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    disabled = await make_account()
    await set_active(setup_engine, disabled.user_id, False)
    assert (await rpc.initialize(stack.mint(disabled, scopes=("employee:read",)))).status == 401

    account = await make_account()
    client_id = f"tmp-client-{uuid.uuid4().hex[:8]}"
    async with setup_engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO oauth_clients (client_id, name, redirect_uris, allowed_scopes, "
                "is_public, is_active) VALUES (:c, 'tmp', ARRAY['http://127.0.0.1/cb'], "
                "ARRAY['employee:read'], true, false)"
            ),
            {"c": client_id},
        )
    token = stack.mint(account, scopes=("employee:read",), client_id=client_id)
    assert (await rpc.initialize(token)).status == 401


async def test_revocation_takes_effect_mid_session(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory, setup_engine: AsyncEngine
) -> None:
    """R-01 on MCP: logout-all / role change / disable invalidate the SAME token."""
    account = await make_account()
    token = stack.mint(account, scopes=("employee:read",))
    await _whoami(rpc, token)

    async with setup_engine.begin() as conn:  # what logout-all or a role change does
        await conn.execute(
            text("UPDATE users SET token_version = token_version + 1 WHERE id = :u"),
            {"u": account.user_id},
        )
    again = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token=token)
    assert again.status == 401


async def test_session_cannot_be_used_by_another_principal(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory
) -> None:
    alice, mallory = await make_account(), await make_account()
    await _whoami(rpc, stack.mint(alice, scopes=("employee:read",)))
    hijack = await rpc.request(
        "tools/call",
        {"name": "whoami", "arguments": {}},
        token=stack.mint(mallory, scopes=("employee:read",)),
    )
    assert hijack.status == 404
    assert str(alice.user_id) not in str(hijack.body)


async def test_unknown_tool_and_invalid_arguments(
    rpc: RawMcp, stack: Stack, make_account: AccountFactory
) -> None:
    account = await make_account()
    token = stack.mint(account, scopes=("employee:read",))
    await rpc.initialize(token)
    unknown = await rpc.request("tools/call", {"name": "WHOAMI", "arguments": {}}, token=token)
    assert unknown.error is not None or unknown.result.get("isError")
    extra = await rpc.request(
        "tools/call", {"name": "whoami", "arguments": {"user_id": "someone-else"}}, token=token
    )
    # whoami takes no arguments: identity can never be supplied by the caller.
    assert extra.error is not None or extra.result.get("isError")
    assert str(account.user_id) not in str(extra.body)
