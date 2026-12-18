"""/api/v1/admin/audit-logs: the organization's audit trail (audit:read).

Same service as the MCP ``get_audit_logs`` tool: the policy engine authorizes
READ_AUDIT, the query is org-scoped (filter + RLS), the window is capped at 31
days, pages at 500 rows, and the call is itself audited by the API middleware.
Rate limited per principal like the MCP tool.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query

from app.api.dependencies.core import ServicesDep, SessionDep, require_permission
from domain.dto.views import AuditLogView, Page
from domain.errors import RateLimited
from domain.policies.permissions import Permission
from domain.principal import Principal
from domain.services.hr_services import AuditQueryService

router = APIRouter(prefix="/admin", tags=["admin: audit"])

AuditReader = Annotated[
    Principal, Depends(require_permission(Permission.AUDIT_READ), scope="function")
]
_audit = AuditQueryService()


@router.get("/audit-logs", response_model=Page[AuditLogView])
async def audit_logs(
    principal: AuditReader,
    services: ServicesDep,
    session: SessionDep,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    user_id: uuid.UUID | None = None,
    action: Annotated[str | None, Query(max_length=128)] = None,
    outcome: Literal["allowed", "denied", "error", "attempted"] | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    cursor: Annotated[str | None, Query(max_length=128)] = None,
) -> Page[AuditLogView]:
    decision = await services.rate_limiter.hit(
        f"api_audit_query:{principal.user_id}",
        limit=services.settings.mcp_audit_query_rate_limit_per_principal,
        window_s=services.settings.rate_limit_window_s,
    )
    if not decision.allowed:
        raise RateLimited(decision.retry_after_s, reason="api_audit_query")
    return await _audit.query(
        session,
        principal,
        since=since,
        until=until,
        limit=limit,
        cursor=cursor,
        user_id=user_id,
        action=action,
        outcome=outcome,
    )
