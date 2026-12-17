"""HR MCP command-line client.

    uv run python -m mcp_client.client login  [--url URL] [--scope "employee:read leave:read"]
    uv run python -m mcp_client.client whoami
    uv run python -m mcp_client.client tools
    uv run python -m mcp_client.client call TOOL --args '{"key": "value"}'
    uv run python -m mcp_client.client logout

Login uses OAuth 2.1 Authorization Code + PKCE with a loopback redirect
(RFC 8252): the browser signs in at the authorization server and the code returns
to a one-shot listener on 127.0.0.1. Tokens are stored with owner-only file
permissions (HR_MCP_TOKEN_FILE, default ~/.hr_mcp/tokens.json).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any

import httpx

from mcp_client import oauth
from mcp_client.rpc import RawMcp

DEFAULT_URL = os.environ.get("HR_MCP_URL", "http://127.0.0.1:8001/mcp")
TOKEN_FILE = Path(os.environ.get("HR_MCP_TOKEN_FILE", Path.home() / ".hr_mcp" / "tokens.json"))
CALLBACK_PATH = "/callback"
_DONE_PAGE = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n"
    b"<!doctype html><p>Signed in. You can close this window.</p>"
)


def _save(data: dict[str, Any]) -> None:
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


def _load() -> dict[str, Any]:
    if not TOKEN_FILE.exists():
        raise SystemExit("not logged in: run `login` first")
    data: dict[str, Any] = json.loads(TOKEN_FILE.read_text(encoding="utf-8"))
    return data


class LoopbackListener:
    """One-shot HTTP listener on 127.0.0.1 for the OAuth redirect (RFC 8252)."""

    def __init__(self) -> None:
        self._server: asyncio.Server | None = None
        self._received: asyncio.Future[str] | None = None
        self.redirect_uri = ""

    async def start(self) -> str:
        self._received = asyncio.get_running_loop().create_future()
        received = self._received

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            request_line = (await reader.readline()).decode("latin-1")
            parts = request_line.split(" ")
            if len(parts) >= 2 and parts[1].startswith(CALLBACK_PATH) and not received.done():
                received.set_result(parts[1])
            writer.write(_DONE_PAGE)
            await writer.drain()
            writer.close()

        self._server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = self._server.sockets[0].getsockname()[1]
        self.redirect_uri = f"http://127.0.0.1:{port}{CALLBACK_PATH}"
        return self.redirect_uri

    async def wait(self, timeout_s: float = 300) -> str:
        assert self._received is not None and self._server is not None
        try:
            path = await asyncio.wait_for(self._received, timeout_s)
        finally:
            self._server.close()
        base = self.redirect_uri.rsplit(CALLBACK_PATH, 1)[0]
        return f"{base}{path}"


async def login(url: str, scope: str | None, client_id: str) -> None:
    async with httpx.AsyncClient(timeout=15) as http:
        info = await oauth.discover(http, url)
        verifier, challenge = oauth.new_pkce()
        state = secrets.token_urlsafe(24)
        listener = LoopbackListener()
        redirect_uri = await listener.start()
        auth_url = oauth.authorization_url(
            info,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=challenge,
            scope=scope,
        )
        print(f"Opening browser for sign-in:\n  {auth_url}")
        webbrowser.open(auth_url)
        callback_url = await listener.wait()
        code = oauth.parse_callback(callback_url, expected_state=state, expected_issuer=info.issuer)
        tokens = await oauth.exchange_code(
            http,
            info,
            code=code,
            code_verifier=verifier,
            redirect_uri=redirect_uri,
            client_id=client_id,
        )
    _save({"url": url, "client_id": client_id, "info": info.__dict__, **tokens.to_dict()})
    print(f"Logged in. Granted scopes: {tokens.scope or '(none)'}")


async def _access_token(http: httpx.AsyncClient, data: dict[str, Any]) -> str:
    if data["expires_at"] - 30 > time.time():
        return str(data["access_token"])
    info = oauth.ServerInfo(**data["info"])
    tokens = await oauth.refresh(
        http, info, refresh_token=data["refresh_token"], client_id=data["client_id"]
    )
    data.update(tokens.to_dict())
    _save(data)
    return tokens.access_token


async def rpc_call(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    data = _load()
    async with httpx.AsyncClient(timeout=30) as http:
        token = await _access_token(http, data)
        mcp = RawMcp(http, data["url"])
        init = await mcp.initialize(token)
        if init.status != 200:
            raise SystemExit(f"MCP initialize failed with HTTP {init.status}: log in again")
        result = await mcp.request(method, params or {}, token=token)
        return result.body or {}


async def logout() -> None:
    data = _load()
    async with httpx.AsyncClient(timeout=15) as http:
        await oauth.revoke(
            http,
            oauth.ServerInfo(**data["info"]),
            token=data["refresh_token"],
            client_id=data["client_id"],
        )
    await asyncio.to_thread(TOKEN_FILE.unlink, missing_ok=True)
    print("Logged out.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HR MCP client")
    sub = parser.add_subparsers(dest="command", required=True)
    p_login = sub.add_parser("login")
    p_login.add_argument("--url", default=DEFAULT_URL)
    p_login.add_argument("--scope", default=None)
    p_login.add_argument("--client-id", default=oauth.DEFAULT_CLIENT_ID)
    sub.add_parser("whoami")
    sub.add_parser("tools")
    p_call = sub.add_parser("call")
    p_call.add_argument("tool")
    p_call.add_argument("--args", default="{}")
    sub.add_parser("logout")
    args = parser.parse_args(argv)

    if args.command == "login":
        asyncio.run(login(args.url, args.scope, args.client_id))
    elif args.command == "whoami":
        print(
            json.dumps(
                asyncio.run(rpc_call("tools/call", {"name": "whoami", "arguments": {}})), indent=2
            )
        )
    elif args.command == "tools":
        print(json.dumps(asyncio.run(rpc_call("tools/list")), indent=2))
    elif args.command == "call":
        arguments = json.loads(args.args)
        print(
            json.dumps(
                asyncio.run(rpc_call("tools/call", {"name": args.tool, "arguments": arguments})),
                indent=2,
            )
        )
    elif args.command == "logout":
        asyncio.run(logout())
    return 0


if __name__ == "__main__":
    sys.exit(main())
