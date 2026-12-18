"""SQL helpers for integration tests."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection

UNIQUE_VIOLATION = "23505"
FOREIGN_KEY_VIOLATION = "23503"
CHECK_VIOLATION = "23514"
INSUFFICIENT_PRIVILEGE = "42501"


async def as_role(conn: AsyncConnection, role: str) -> None:
    """Switch the current transaction to ``role`` (requires a superuser session)."""
    if role not in {"hr_app", "hr_owner", "hr_auth"}:
        raise ValueError(role)
    await conn.execute(text(f"SET LOCAL ROLE {role}"))


async def reset_role(conn: AsyncConnection) -> None:
    await conn.execute(text("RESET ROLE"))


def sqlstate_of(exc: DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)


async def expect_sqlstate(
    conn: AsyncConnection, sqlstate: str, sql: str, params: dict[str, Any] | None = None
) -> None:
    """Assert ``sql`` fails with ``sqlstate``; a savepoint keeps the outer transaction usable."""
    with pytest.raises(DBAPIError) as info:
        async with conn.begin_nested():
            await conn.execute(text(sql), params or {})
    assert sqlstate_of(info.value) == sqlstate, f"expected {sqlstate}, got {info.value.orig!r}"


async def scalar(conn: AsyncConnection, sql: str, params: dict[str, Any] | None = None) -> Any:
    return (await conn.execute(text(sql), params or {})).scalar_one()
