"""R-02 completeness: nothing reachable is left out of the access matrix.

Every registered MCP tool and every authenticated FastAPI route must appear in
access_matrix.py, either with per-target expectations (exercised by
test_access_matrix.py) or as a documented targetless entry whose referenced test
exists. Adding a tool or route without a matrix row fails the build.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute, iter_route_contexts

from app.api.routes.public import PUBLIC_PATHS
from mcp_server.policies.registry import PROMPT_POLICIES, RESOURCE_POLICIES, TOOL_POLICIES
from tests.security.access_matrix import (
    ADMIN_TOOLS,
    API_MATRIX,
    API_TARGETLESS,
    PROMPT_DISCOVERY,
    PROMPT_TESTS,
    RESOURCE_DISCOVERY,
    RESOURCE_MATRIX,
    TARGETLESS_RESOURCES,
    TARGETLESS_TOOLS,
    TOOL_MATRIX,
)

pytestmark = pytest.mark.security

PROJECT = Path(__file__).resolve().parents[2]


def _reference_exists(reference: str) -> bool:
    path, _, test = reference.partition("::")
    file = PROJECT / path
    if not file.is_file():
        return False
    return not test or re.search(rf"def {re.escape(test)}\(", file.read_text("utf-8")) is not None


def test_every_mcp_tool_is_in_the_matrix() -> None:
    registered = set(TOOL_POLICIES)
    covered = set(TOOL_MATRIX) | set(TARGETLESS_TOOLS)
    assert not set(TOOL_MATRIX) & set(TARGETLESS_TOOLS), "a tool is listed twice"
    assert registered == covered, {
        "missing": sorted(registered - covered),
        "stale": sorted(covered - registered),
    }
    assert registered == ADMIN_TOOLS  # discovery matrix also covers every tool


def test_every_authenticated_route_is_in_the_matrix(app: FastAPI) -> None:
    routes: set[tuple[str, str]] = set()
    for context in iter_route_contexts(app.routes):
        route = context.original_route
        if not isinstance(route, APIRoute) or not context.path or context.path in PUBLIC_PATHS:
            continue
        routes |= {(method, context.path) for method in route.methods - {"HEAD", "OPTIONS"}}
    covered = set(API_MATRIX) | set(API_TARGETLESS)
    assert routes == covered, {
        "missing": sorted(routes - covered),
        "stale": sorted(covered - routes),
    }


def test_every_resource_and_prompt_is_in_the_matrix() -> None:
    registered = set(RESOURCE_POLICIES)
    covered = set(RESOURCE_MATRIX) | set(TARGETLESS_RESOURCES)
    assert not set(RESOURCE_MATRIX) & set(TARGETLESS_RESOURCES)
    assert registered == covered, {
        "missing": sorted(registered - covered),
        "stale": sorted(covered - registered),
    }
    assert registered == RESOURCE_DISCOVERY["admin"]
    assert set(PROMPT_POLICIES) == set(PROMPT_TESTS) == PROMPT_DISCOVERY["admin"]


@pytest.mark.parametrize(
    "reference",
    sorted(
        {
            *TARGETLESS_TOOLS.values(),
            *API_TARGETLESS.values(),
            *TARGETLESS_RESOURCES.values(),
            *PROMPT_TESTS.values(),
        }
    ),
)
def test_targetless_references_point_to_real_tests(reference: str) -> None:
    assert _reference_exists(reference), reference
