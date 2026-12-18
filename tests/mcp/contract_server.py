"""A minimal FastMCP server used to pin FastMCP behaviour (Gate G5, risk R-04).

It uses only FastMCP's own building blocks (JWTVerifier, RemoteAuthProvider,
require_scopes, Middleware, get_access_token), never our application code, so the
contract tests describe the framework itself.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import uvicorn
from fastmcp import FastMCP
from fastmcp.exceptions import PromptError, ResourceError
from fastmcp.server.auth import RemoteAuthProvider, require_scopes
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import JSONResponse

LOCKED = "audit:read"
AS_URL = "https://auth.contract.example"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class Recorder(Middleware):
    """Records what our own middleware can observe around each tool call."""

    calls: list[tuple[str, str]] = field(default_factory=list)

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: Any) -> Any:
        name = context.message.name
        try:
            result = await call_next(context)
        except Exception as exc:
            self.calls.append((name, type(exc).__name__))
            raise
        self.calls.append((name, "ok"))
        return result


@dataclass
class ContractServer:
    base_url: str
    resource_url: str
    issuer: str
    recorder: Recorder
    _server: uvicorn.Server
    _thread: threading.Thread

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)


def start_contract_server(jwks: dict[str, Any], issuer: str) -> ContractServer:
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    resource_url = f"{base_url}/mcp"
    recorder = Recorder()

    verifier = JWTVerifier(
        jwks_uri=f"{base_url}/test-jwks.json",
        issuer=issuer,
        audience=resource_url,
        algorithm="ES256",
    )
    auth = RemoteAuthProvider(
        token_verifier=verifier,
        authorization_servers=[AnyHttpUrl(AS_URL)],
        base_url=base_url,
    )
    mcp: FastMCP[Any] = FastMCP(
        "contract", auth=auth, middleware=[recorder], mask_error_details=True
    )

    @mcp.custom_route("/test-jwks.json", methods=["GET"])
    async def jwks_route(_: Request) -> JSONResponse:
        return JSONResponse(jwks)

    @mcp.tool
    async def whoami() -> dict[str, Any]:
        token = get_access_token()
        assert token is not None
        return {"sub": token.claims.get("sub"), "scopes": sorted(token.scopes)}

    @mcp.tool(auth=require_scopes(LOCKED))
    async def secret() -> str:
        return "classified"

    @mcp.tool
    async def explode() -> str:
        raise ValueError("internal detail that must stay hidden")

    @mcp.resource("hr://explode/{mode}")
    async def explode_resource(mode: str) -> str:
        if mode == "coded":
            raise ResourceError("not_found: coded message")
        raise ValueError("internal resource detail")

    @mcp.prompt
    def explode_prompt(mode: str) -> str:
        if mode == "coded":
            raise PromptError("invalid_argument: coded message")
        raise ValueError("internal prompt detail")

    @mcp.resource("hr://open")
    async def open_resource() -> str:
        return "open"

    @mcp.resource("hr://locked", auth=require_scopes(LOCKED))
    async def locked_resource() -> str:
        return "SECRET-RESOURCE-CONTENT"

    @mcp.resource("hr://items/{item_id}", auth=require_scopes(LOCKED))
    async def locked_template(item_id: str) -> str:
        return f"SECRET-ITEM-{item_id}"

    @mcp.prompt(auth=require_scopes(LOCKED))
    def locked_prompt() -> str:
        return "SECRET-PROMPT-CONTENT"

    @mcp.prompt
    def open_prompt() -> str:
        return "public instructions"

    app = mcp.http_app(path="/mcp", json_response=True)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="fastmcp-contract", daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("contract server failed to start")
        time.sleep(0.05)
    return ContractServer(base_url, resource_url, issuer, recorder, server, thread)
