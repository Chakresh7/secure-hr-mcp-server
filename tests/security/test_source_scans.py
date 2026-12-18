"""Phase 9 static checks over the runtime source tree (AST, not grep).

* SQL text is never built by string interpolation: no f-string, ``%`` or
  ``.format`` as the first argument of text()/execute()/exec_driver_sql().
  Migrations are exempt: DDL identifiers (role and table names from module
  constants) cannot be bound parameters; they never contain input.
* No token passthrough: the MCP server never sends an Authorization header
  downstream; its only outbound HTTP is the JWKS fetch, with no headers.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

from database.roles import TENANT_GUC, USER_GUC
from database.session import SET_TENANT_SQL_TEXT

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_PACKAGES = ("app", "core", "database", "domain", "mcp_server", "mcp_client", "scripts")
SQL_CALLS = frozenset({"text", "execute", "exec_driver_sql"})


def _modules(*packages: str) -> Iterator[tuple[Path, ast.Module]]:
    for package in packages:
        for path in sorted((ROOT / package).rglob("*.py")):
            yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def _interpolated(node: ast.expr) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod | ast.Add):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def test_sql_text_is_never_built_by_interpolation() -> None:
    offenders = [
        f"{path.relative_to(ROOT)}:{node.lineno}"
        for path, tree in _modules(*RUNTIME_PACKAGES)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and _call_name(node) in SQL_CALLS
        and node.args
        and _interpolated(node.args[0])
    ]
    assert offenders == []


def test_scan_detects_interpolated_sql() -> None:
    """The scanner itself works (a scan that finds nothing must be able to)."""
    tree = ast.parse('session.execute(text(f"SELECT {x}"))\nconn.execute("a" + b)')
    hits = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and _call_name(n) in SQL_CALLS and _interpolated(n.args[0])
    ]
    assert len(hits) == 2


def test_tenant_sql_literal_matches_the_guc_names() -> None:
    assert f"set_config('{TENANT_GUC}', :org_id, true)" in SET_TENANT_SQL_TEXT
    assert f"set_config('{USER_GUC}', :user_id, true)" in SET_TENANT_SQL_TEXT


#: The only headers the MCP server may set on outbound requests.
OUTBOUND_HEADER_ALLOW_LIST = frozenset({"accept"})


def _safe_headers(node: ast.expr) -> bool:
    """A literal dict whose keys are all literal, allow-listed header names."""
    return isinstance(node, ast.Dict) and all(
        isinstance(key, ast.Constant)
        and isinstance(key.value, str)
        and key.value.lower() in OUTBOUND_HEADER_ALLOW_LIST
        for key in node.keys
    )


def test_mcp_server_never_sends_an_authorization_header() -> None:
    offenders: list[str] = []
    outbound: list[str] = []
    for path, tree in _modules("mcp_server"):
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.lower() == "authorization"
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
            for kw in node.keywords if isinstance(node, ast.Call) else ():
                if kw.arg == "headers" and not _safe_headers(kw.value):
                    outbound.append(f"{path.relative_to(ROOT)}:{node.lineno}")
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "httpx"
                and node.attr in ("AsyncClient", "Client")
                and path.name != "jwks.py"
            ):
                outbound.append(f"{path.relative_to(ROOT)}:{node.lineno} (httpx client)")
    assert offenders == []
    assert outbound == []
