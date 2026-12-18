"""Writes audit rows in their OWN transaction (committed immediately), so denied
and failed operations are recorded even when the business transaction rolls back.

The session sets the tenant context from the audited principal; pre-auth events
are written with org_id NULL (allowed by the audit_insert RLS policy, invisible to
every tenant afterwards). The runtime role may only INSERT/SELECT audit_logs.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from database.models import AuditLog
from database.models.enums import AuditOutcome
from database.session import set_tenant_context
from domain.audit import AuditContext

logger = logging.getLogger("hr.audit")

_MAX_METADATA_BYTES = 8_192


class AuditWriteError(RuntimeError):
    pass


class AuditWriter:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def write(
        self,
        context: AuditContext,
        *,
        outcome: str,
        reason: str | None,
        phase: str | None = None,
    ) -> None:
        """Persist one row. Raises AuditWriteError so callers decide fail-open/closed."""
        metadata: dict[str, Any] = dict(context.metadata)
        if context.decisions:
            metadata["decisions"] = context.decisions
        if phase is not None:
            metadata["phase"] = phase
        if len(json.dumps(metadata, default=str)) > _MAX_METADATA_BYTES:
            metadata = {"truncated": True, "phase": phase}
        try:
            async with self._session_factory() as session, session.begin():
                if context.org_id is not None:
                    await set_tenant_context(
                        session, org_id=context.org_id, user_id=context.user_id
                    )
                await session.execute(
                    insert(AuditLog).values(
                        org_id=context.org_id,
                        user_id=context.user_id,
                        client_id=context.client_id,
                        action=context.action[:128],
                        resource_type=context.resource_type,
                        resource_id=(context.resource_id or None) and context.resource_id[:128],
                        outcome=AuditOutcome(outcome),
                        reason=(reason or None) and reason[:256],
                        request_id=context.request_id,
                        client_ip=context.client_ip,
                        user_agent=(context.user_agent or None) and context.user_agent[:512],
                        metadata_=json.loads(json.dumps(metadata, default=str)),
                    )
                )
        except Exception as exc:
            raise AuditWriteError("audit write failed") from exc

    async def write_or_log(
        self, context: AuditContext, *, outcome: str, reason: str | None, phase: str | None = None
    ) -> None:
        """Fail-open variant for read paths: never breaks the response, but loudly."""
        try:
            await self.write(context, outcome=outcome, reason=reason, phase=phase)
        except AuditWriteError as exc:
            logger.critical(
                "AUDIT WRITE FAILED",
                extra={
                    "action": context.action,
                    "request_id": context.request_id,
                    "error": type(exc.__cause__).__name__,
                },
            )
