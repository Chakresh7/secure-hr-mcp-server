"""End-to-end MCP authorization: client library + live AS + live MCP server, all HTTP.

Walks the MCP spec flow exactly as a real client does (the browser step is driven
headlessly through the real login form).
"""

from __future__ import annotations

import html
import re
import secrets

import httpx
import pytest

from mcp_client import oauth
from mcp_client.rpc import RawMcp
from tests.support.app_fixtures import AccountFactory
from tests.support.live_stack import Stack

pytestmark = [pytest.mark.integration, pytest.mark.security]

REDIRECT = "http://127.0.0.1:53999/callback"


async def test_full_flow_discovery_pkce_login_mcp_refresh_revoke(
    stack: Stack, make_account: AccountFactory
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    async with httpx.AsyncClient(timeout=15) as http:
        # 1. Discovery from nothing but the MCP URL.
        info = await oauth.discover(http, stack.mcp_url)
        assert info.issuer == stack.api_url
        assert info.resource == stack.mcp_url

        # 2. Authorization request with PKCE; the "browser" signs in.
        verifier, challenge = oauth.new_pkce()
        state = secrets.token_urlsafe(16)
        url = oauth.authorization_url(
            info,
            client_id=oauth.DEFAULT_CLIENT_ID,
            redirect_uri=REDIRECT,
            state=state,
            code_challenge=challenge,
            scope="employee:read employee:read_all leave:read",
        )
        page = await http.get(url)
        assert page.status_code == 200
        sealed = html.unescape(re.search(r'name="auth_request" value="([^"]+)"', page.text)[1])  # type: ignore[index]
        submit = await http.post(
            f"{stack.api_url}/oauth/authorize",
            data={
                "auth_request": sealed,
                "username": hr.username,
                "password": hr.password,
                "action": "approve",
            },
        )
        assert submit.status_code == 303

        # 3. The callback is validated (state + RFC 9207 iss) and the code exchanged.
        code = oauth.parse_callback(
            submit.headers["location"], expected_state=state, expected_issuer=info.issuer
        )
        tokens = await oauth.exchange_code(
            http,
            info,
            code=code,
            code_verifier=verifier,
            redirect_uri=REDIRECT,
            client_id=oauth.DEFAULT_CLIENT_ID,
        )
        assert set(tokens.scope.split()) == {"employee:read", "employee:read_all", "leave:read"}

        # 4. Call the MCP server with the access token.
        mcp = RawMcp(http, stack.mcp_url)
        assert (await mcp.initialize(tokens.access_token)).status == 200
        who = await mcp.request(
            "tools/call", {"name": "whoami", "arguments": {}}, token=tokens.access_token
        )
        me = who.result["structuredContent"]
        assert me["user_id"] == str(hr.user_id)
        assert set(me["effective_permissions"]) == set(tokens.scope.split())

        # 5. Refresh, then revoke: the revoked refresh token is dead.
        refreshed = await oauth.refresh(
            http, info, refresh_token=tokens.refresh_token, client_id=oauth.DEFAULT_CLIENT_ID
        )
        assert refreshed.access_token != tokens.access_token
        await oauth.revoke(
            http, info, token=refreshed.refresh_token, client_id=oauth.DEFAULT_CLIENT_ID
        )
        with pytest.raises(oauth.OAuthClientError):
            await oauth.refresh(
                http, info, refresh_token=refreshed.refresh_token, client_id=oauth.DEFAULT_CLIENT_ID
            )


async def test_client_rejects_forged_callbacks(stack: Stack) -> None:
    good = f"{REDIRECT}?code=hrc_x&state=abc&iss={stack.api_url}"
    assert oauth.parse_callback(good, expected_state="abc", expected_issuer=stack.api_url)
    for bad in (
        f"{REDIRECT}?code=hrc_x&state=WRONG&iss={stack.api_url}",  # CSRF
        f"{REDIRECT}?code=hrc_x&state=abc&iss=https://evil.example",  # AS mix-up
        f"{REDIRECT}?code=hrc_x&state=abc",  # missing iss
        f"{REDIRECT}?code=a&code=b&state=abc&iss={stack.api_url}",  # duplicated params
        f"{REDIRECT}?error=access_denied&state=abc&iss={stack.api_url}",
    ):
        with pytest.raises(oauth.OAuthClientError):
            oauth.parse_callback(bad, expected_state="abc", expected_issuer=stack.api_url)
