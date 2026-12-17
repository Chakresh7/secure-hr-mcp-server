"""OAuth 2.1 (Authorization Code + PKCE) client side of the MCP authorization spec.

Discovery: MCP endpoint -> 401 with resource_metadata -> RFC 9728 protected
resource metadata -> RFC 8414 authorization server metadata (issuer must match).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

DEFAULT_CLIENT_ID = "hr-mcp-cli"
_RESOURCE_METADATA = re.compile(r'resource_metadata="([^"]+)"')


class OAuthClientError(Exception):
    pass


@dataclass(frozen=True)
class ServerInfo:
    resource: str
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    revocation_endpoint: str | None


@dataclass(frozen=True)
class TokenSet:
    access_token: str
    refresh_token: str
    expires_at: float
    scope: str

    @classmethod
    def from_response(cls, body: dict[str, Any]) -> TokenSet:
        return cls(
            access_token=body["access_token"],
            refresh_token=body["refresh_token"],
            expires_at=time.time() + int(body["expires_in"]),
            scope=body.get("scope", ""),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "scope": self.scope,
        }


async def discover(http: httpx.AsyncClient, mcp_url: str) -> ServerInfo:
    probe = await http.post(
        mcp_url,
        json={"jsonrpc": "2.0", "id": 0, "method": "ping"},
        headers={"Accept": "application/json, text/event-stream"},
    )
    if probe.status_code != 401:
        raise OAuthClientError(f"expected 401 from MCP endpoint, got {probe.status_code}")
    match = _RESOURCE_METADATA.search(probe.headers.get("www-authenticate", ""))
    if not match:
        raise OAuthClientError("MCP server did not advertise resource metadata")
    prm = (await http.get(match.group(1))).raise_for_status().json()
    servers = prm.get("authorization_servers") or []
    if not servers:
        raise OAuthClientError("no authorization server advertised")
    issuer = str(servers[0]).rstrip("/")
    metadata = (
        (await http.get(f"{issuer}/.well-known/oauth-authorization-server"))
        .raise_for_status()
        .json()
    )
    if str(metadata.get("issuer", "")).rstrip("/") != issuer:
        raise OAuthClientError("authorization server metadata issuer mismatch")
    if "S256" not in metadata.get("code_challenge_methods_supported", []):
        raise OAuthClientError("authorization server does not support PKCE S256")
    return ServerInfo(
        resource=str(prm.get("resource", mcp_url)).rstrip("/"),
        issuer=issuer,
        authorization_endpoint=metadata["authorization_endpoint"],
        token_endpoint=metadata["token_endpoint"],
        revocation_endpoint=metadata.get("revocation_endpoint"),
    )


def new_pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)[:96]
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    return verifier, challenge


def authorization_url(
    info: ServerInfo,
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    scope: str | None = None,
) -> str:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "resource": info.resource,
    }
    if scope:
        params["scope"] = scope
    return f"{info.authorization_endpoint}?{urlencode(params)}"


def parse_callback(callback_url: str, *, expected_state: str, expected_issuer: str) -> str:
    """Return the authorization code after validating state and iss (RFC 9207)."""
    query = parse_qs(urlsplit(callback_url).query)

    def one(name: str) -> str | None:
        values = query.get(name)
        return values[0] if values and len(values) == 1 else None

    state = one("state") or ""
    if not hmac.compare_digest(state, expected_state):
        raise OAuthClientError("state mismatch (possible CSRF)")
    if (one("iss") or "").rstrip("/") != expected_issuer:
        raise OAuthClientError("issuer mismatch (possible mix-up attack)")
    if one("error"):
        raise OAuthClientError(f"authorization failed: {one('error')}")
    code = one("code")
    if not code:
        raise OAuthClientError("no authorization code in callback")
    return code


async def exchange_code(
    http: httpx.AsyncClient,
    info: ServerInfo,
    *,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    client_id: str,
) -> TokenSet:
    response = await http.post(
        info.token_endpoint,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "resource": info.resource,
        },
    )
    if response.status_code != 200:
        raise OAuthClientError(f"token exchange failed: {response.json().get('error')}")
    return TokenSet.from_response(response.json())


async def refresh(
    http: httpx.AsyncClient, info: ServerInfo, *, refresh_token: str, client_id: str
) -> TokenSet:
    response = await http.post(
        info.token_endpoint,
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        },
    )
    if response.status_code != 200:
        raise OAuthClientError(f"refresh failed: {response.json().get('error')}")
    return TokenSet.from_response(response.json())


async def revoke(http: httpx.AsyncClient, info: ServerInfo, *, token: str, client_id: str) -> None:
    if info.revocation_endpoint:
        await http.post(info.revocation_endpoint, data={"token": token, "client_id": client_id})
