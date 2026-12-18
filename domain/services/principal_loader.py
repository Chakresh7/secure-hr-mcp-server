"""Builds the request Principal from verified token claims plus database state.

Shared by FastAPI (Phase 3) and FastMCP (Phase 5): one identity code path.

Order matters for RLS (ADR-11): the tenant context is set from the token's `org`
claim *before* the user row is read. A forged `org` therefore finds no row (RLS
plus the explicit org filter) and the request fails closed.
"""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from database.session import set_tenant_context
from domain.errors import InvalidToken
from domain.policies.permissions import Permission
from domain.principal import Principal

_KNOWN_PERMISSIONS = frozenset(p.value for p in Permission)

# One round trip: user state, linked employee, roles and effective permissions.
_PRINCIPAL_SQL = text(
    """
    SELECT
        u.is_active,
        u.token_version,
        e.id AS employee_id,
        ARRAY(
            SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
            WHERE ur.user_id = u.id ORDER BY r.name
        ) AS roles,
        ARRAY(
            SELECT DISTINCT p.name FROM user_roles ur
            JOIN role_permissions rp ON rp.role_id = ur.role_id
            JOIN permissions p ON p.id = rp.permission_id
            WHERE ur.user_id = u.id
        ) AS permissions
    FROM users u
    LEFT JOIN employees e ON e.user_id = u.id AND e.org_id = u.org_id
    WHERE u.id = :user_id AND u.org_id = :org_id
    """
)

_CLIENT_ACTIVE_SQL = text("SELECT is_active FROM oauth_clients WHERE client_id = :client_id")


class PrincipalLoader:
    async def load(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        org_id: uuid.UUID,
        token_version: int,
        token_scopes: frozenset[str] | None = None,
        client_id: str | None = None,
        request_id: str | None = None,
    ) -> Principal:
        await set_tenant_context(session, org_id=org_id, user_id=user_id)
        row = (
            await session.execute(_PRINCIPAL_SQL, {"user_id": user_id, "org_id": org_id})
        ).one_or_none()
        if row is None:
            raise InvalidToken(reason="principal_not_found")
        if not row.is_active:
            raise InvalidToken(reason="user_disabled")
        if row.token_version != token_version:
            raise InvalidToken(reason="token_version_mismatch")
        if client_id is not None:
            active = (
                await session.execute(_CLIENT_ACTIVE_SQL, {"client_id": client_id})
            ).scalar_one_or_none()
            if not active:
                raise InvalidToken(reason="client_inactive")

        # Unknown names (should never happen; startup drift check in Phase 4) are
        # ignored: deny by default.
        permissions = frozenset(
            Permission(name) for name in row.permissions if name in _KNOWN_PERMISSIONS
        )
        if token_scopes is not None:
            permissions = frozenset(p for p in permissions if p.value in token_scopes)

        return Principal(
            user_id=user_id,
            org_id=org_id,
            employee_id=row.employee_id,
            roles=frozenset(row.roles),
            permissions=permissions,
            client_id=client_id,
            token_scopes=token_scopes,
            request_id=request_id,
        )
