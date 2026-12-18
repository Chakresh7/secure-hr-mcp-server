"""Shared pytest plugin. Live stack: the real FastAPI AS and the real MCP server, both
over HTTP, wired exactly as in production (MCP fetches JWKS from the API)."""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app.main import create_app
from core.config import Settings
from core.security import KeyRing, TokenService, jwk_thumbprint
from mcp_client.rpc import RawMcp
from mcp_server.server import create_mcp_app
from tests.support.accounts import Account
from tests.support.live import LiveServer, free_port, serve


@dataclass
class Stack:
    settings: Settings
    api_url: str
    mcp_url: str
    signing_key: ec.EllipticCurvePrivateKey

    def mint(
        self,
        account: Account,
        *,
        scopes: tuple[str, ...] | None = None,
        client_id: str | None = "hr-mcp-cli",
        token_version: int = 0,
    ) -> str:
        """A correctly signed MCP access token (as the AS would issue it)."""
        return (
            TokenService(
                KeyRing.from_keys(self.signing_key), issuer=self.settings.oauth_issuer, leeway_s=30
            )
            .issue_access_token(
                subject=account.user_id,
                org_id=account.org_id,
                token_version=token_version,
                audience=self.mcp_url,
                ttl_s=300,
                scopes=scopes if scopes is not None else (),
                client_id=client_id,
            )
            .token
        )

    def claims(self, account: Account, **overrides: Any) -> dict[str, Any]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.settings.oauth_issuer,
            "sub": str(account.user_id),
            "aud": self.mcp_url,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": uuid.uuid4().hex,
            "org": str(account.org_id),
            "ver": 0,
            "scope": "employee:read",
            "client_id": "hr-mcp-cli",
        }
        claims.update(overrides)
        return {k: v for k, v in claims.items() if v is not None}

    def sign(
        self,
        claims: dict[str, Any],
        *,
        key: ec.EllipticCurvePrivateKey | None = None,
        **header: Any,
    ) -> str:
        key = key or self.signing_key
        headers = {"kid": jwk_thumbprint(self.signing_key.public_key()), "typ": "at+jwt", **header}
        return jwt.encode(claims, key, algorithm="ES256", headers=headers)


@pytest.fixture(scope="session")
def stack(
    api_settings: Settings, signing_key: ec.EllipticCurvePrivateKey, pg_server: object
) -> Iterator[Stack]:
    api_port, mcp_port = free_port(), free_port()
    settings = api_settings.model_copy(
        update={
            "oauth_issuer": f"http://127.0.0.1:{api_port}",
            "mcp_resource_uri": f"http://127.0.0.1:{mcp_port}/mcp",
            "jwks_uri": None,
        }
    )
    servers: list[LiveServer] = []
    try:
        servers.append(serve(create_app(settings), api_port, name="api"))
        servers.append(serve(create_mcp_app(settings), mcp_port, name="mcp"))
        yield Stack(settings, servers[0].url, settings.mcp_resource_uri, signing_key)
    finally:
        for server in reversed(servers):
            server.stop()


@pytest.fixture
async def rpc(stack: Stack) -> AsyncIterator[RawMcp]:
    async with httpx.AsyncClient(timeout=15) as http:
        yield RawMcp(http, stack.mcp_url)
