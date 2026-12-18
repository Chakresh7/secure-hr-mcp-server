"""Diagnostic tool: who am I, as the server sees it (identity comes from the token)."""

from __future__ import annotations

import uuid
from typing import Any

from fastmcp import FastMCP
from pydantic import BaseModel

from mcp_server.context import current_principal
from mcp_server.policies.registry import secured_tool


class WhoAmI(BaseModel):
    user_id: uuid.UUID
    org_id: uuid.UUID
    employee_id: uuid.UUID | None
    roles: list[str]
    effective_permissions: list[str]
    client_id: str | None


def register(mcp: FastMCP[Any]) -> None:
    @secured_tool(
        mcp,
        "whoami",
        description=(
            "Return the authenticated caller's identity and EFFECTIVE permissions "
            "(database permissions limited to what this client was granted). Takes no "
            "arguments: identity always comes from the access token."
        ),
        idempotent=True,
    )
    async def whoami() -> WhoAmI:
        principal = current_principal()
        return WhoAmI(
            user_id=principal.user_id,
            org_id=principal.org_id,
            employee_id=principal.employee_id,
            roles=sorted(principal.roles),
            effective_permissions=sorted(p.value for p in principal.permissions),
            client_id=principal.client_id,
        )
