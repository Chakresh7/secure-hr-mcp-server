"""Async engine/session factories and tenant-context propagation for RLS."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from core.config import Settings


def create_engine(url: URL, settings: Settings) -> AsyncEngine:
    return create_async_engine(
        url,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_timeout=settings.db_pool_timeout_s,
        pool_pre_ping=True,
        echo=settings.db_echo,
        # Never write bound parameters (tokens, hashes, personal data) into logs
        # or exception messages outside dev.
        hide_parameters=not settings.is_dev,
    )


def create_runtime_engine(settings: Settings) -> AsyncEngine:
    """Engine for the least-privilege runtime role (hr_app)."""
    return create_engine(settings.runtime_db_url(), settings)


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False, autoflush=False)


async def session_scope(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Yield a session inside a transaction: commit on success, roll back on error."""
    async with factory() as session, session.begin():
        yield session


#: A literal (no f-string: SQL text is never built by interpolation, Phase 9 scan).
#: tests/security/test_source_scans.py pins the GUC names to database.roles.
SET_TENANT_SQL_TEXT = (
    "SELECT set_config('app.org_id', :org_id, true), set_config('app.user_id', :user_id, true)"
)
_SET_TENANT_SQL = text(SET_TENANT_SQL_TEXT)


async def set_tenant_context(
    executor: AsyncSession | AsyncConnection,
    *,
    org_id: uuid.UUID,
    user_id: uuid.UUID | None = None,
) -> None:
    """Bind the current *transaction* to a tenant for RLS.

    ``set_config(..., true)`` is transaction-local (``SET LOCAL`` semantics), so the
    value cannot bleed into the next transaction on a pooled connection. Must be
    called after the transaction has begun (SQLAlchemy autobegins on first execute).
    """
    await executor.execute(
        _SET_TENANT_SQL,
        {"org_id": str(org_id), "user_id": str(user_id) if user_id else ""},
    )
