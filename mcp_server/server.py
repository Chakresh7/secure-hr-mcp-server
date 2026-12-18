"""FastMCP server factory: an OAuth 2.1 resource server (ADR-01, ADR-13).

* Holds NO signing key: only the JWKS URL of the authorization server.
* Accepts only tokens with aud == MCP_RESOURCE_URI (HrTokenVerifier, R5-1).
* Publishes RFC 9728 protected resource metadata pointing at the AS.
* Streamable HTTP only. STDIO is not offered: FastMCP skips component
  authorization on STDIO (Gate G5 finding).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

from fastmcp import FastMCP
from fastmcp.server.auth import RemoteAuthProvider
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from core.config import Settings
from database.session import create_runtime_engine, create_session_factory
from domain.policies.catalog import verify_catalog
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.services.principal_loader import PrincipalLoader
from mcp_server.auth.jwks import JwksCache, http_fetcher
from mcp_server.auth.verifier import HrTokenVerifier
from mcp_server.middleware.request_context import RequestContextMiddleware
from mcp_server.middleware.tool_gate import ToolGateDecisionMiddleware
from mcp_server.policies.registry import assert_policy_coverage
from mcp_server.prompts import assistants
from mcp_server.resources import hr as hr_resources
from mcp_server.tools import employees, hr, system

INSTRUCTIONS = (
    "Secure HR MCP server. Access control is enforced by the server for every call: "
    "never ask for or invent user identifiers to act as someone else. If a call "
    "returns forbidden or not_found, report it and do not retry with other IDs."
)


def create_mcp_app(settings: Settings) -> Starlette:
    resource = urlsplit(settings.mcp_resource_uri)
    origin = f"{resource.scheme}://{resource.netloc}"
    mcp_path = resource.path or "/mcp"

    engine = create_runtime_engine(settings)
    session_factory = create_session_factory(engine)
    jwks = JwksCache(
        http_fetcher(settings.effective_jwks_uri),
        ttl_s=settings.jwks_cache_ttl_s,
        min_refresh_interval_s=settings.jwks_min_refresh_interval_s,
    )
    verifier = HrTokenVerifier(
        jwks=jwks,
        issuer=settings.oauth_issuer,
        audience=settings.mcp_resource_uri,
        leeway_s=settings.jwt_leeway_s,
        session_factory=session_factory,
        loader=PrincipalLoader(),
        base_url=origin,
    )
    auth = RemoteAuthProvider(
        token_verifier=verifier,
        authorization_servers=[AnyHttpUrl(settings.oauth_issuer)],
        base_url=origin,
        scopes_supported=sorted(p.value for p in Permission),
        resource_name="Secure HR MCP",
    )

    @asynccontextmanager
    async def lifespan(_: FastMCP[Any]) -> AsyncIterator[None]:
        try:
            POLICY.assert_complete()
            await assert_policy_coverage(mcp)
            async with session_factory() as session:
                await verify_catalog(session)
            yield
        finally:
            await engine.dispose()

    mcp: FastMCP[Any] = FastMCP(
        "secure-hr",
        instructions=INSTRUCTIONS,
        auth=auth,
        middleware=[
            RequestContextMiddleware(session_factory),
            ToolGateDecisionMiddleware(),
        ],
        lifespan=lifespan,
        mask_error_details=True,
        strict_input_validation=True,
    )
    for module in (system, employees, hr, hr_resources, assistants):
        module.register(mcp)

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    return mcp.http_app(path=mcp_path)
