"""Public endpoints, response hygiene, and route coverage (deny by default)."""

from __future__ import annotations

import re
import uuid

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute, iter_route_contexts

from app.api.routes.public import PUBLIC_PATHS

pytestmark = pytest.mark.integration


async def test_health_and_readiness(client: httpx.AsyncClient) -> None:
    assert (await client.get("/healthz")).json() == {"status": "ok"}
    assert (await client.get("/readyz")).json() == {"status": "ok"}


async def test_jwks_is_cacheable_and_public_only(client: httpx.AsyncClient) -> None:
    response = await client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "public, max-age=300"
    (key,) = response.json()["keys"]
    assert set(key) == {"kty", "crv", "x", "y", "kid", "use", "alg"}


async def test_request_id_is_generated_or_propagated(client: httpx.AsyncClient) -> None:
    generated = await client.get("/healthz")
    assert re.fullmatch(r"[0-9a-f]{32}", generated.headers["x-request-id"])
    propagated = await client.get("/healthz", headers={"X-Request-ID": "trace-12345678"})
    assert propagated.headers["x-request-id"] == "trace-12345678"
    # Malformed inbound IDs (header injection attempts) are replaced.
    hostile = await client.get("/healthz", headers={"X-Request-ID": "bad id<script>"})
    assert hostile.headers["x-request-id"] != "bad id<script>"


async def test_baseline_headers_and_problem_format(client: httpx.AsyncClient) -> None:
    response = await client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["request_id"] == response.headers["x-request-id"]


async def test_openapi_disabled_outside_dev(client: httpx.AsyncClient) -> None:
    assert (await client.get("/openapi.json")).status_code == 404
    assert (await client.get("/docs")).status_code == 404


def api_routes(app: FastAPI) -> list[tuple[str, set[str]]]:
    """Effective (prefixed) paths of all API routes, including nested routers.

    FastAPI 0.168 keeps included routers nested; iter_route_contexts() is the same
    flattening its OpenAPI generator uses.
    """
    routes = []
    for context in iter_route_contexts(app.routes):
        route = context.original_route
        if isinstance(route, APIRoute) and context.path:
            routes.append((context.path, set(route.methods)))
    return routes


def _concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)


async def test_every_non_public_route_rejects_anonymous_requests(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    """Deny by default: new routes must authenticate unless explicitly public."""
    checked = 0
    for path, methods in api_routes(app):
        if path in PUBLIC_PATHS:
            continue
        for method in methods - {"HEAD", "OPTIONS"}:
            response = await client.request(method, _concrete(path), json={})
            assert response.status_code == 401, (method, path, response.status_code)
            checked += 1
    assert checked >= 9


def test_public_allow_list_matches_real_routes(app: FastAPI) -> None:
    assert {path for path, _ in api_routes(app)} >= PUBLIC_PATHS
