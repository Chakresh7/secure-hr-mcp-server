"""Role administration and permission inspection.

* Every operation is authorized through the central POLICY engine (defense in
  depth: routes also guard).
* Targets must belong to the caller's organization (ADR-14). Roles are global
  definitions, but assignments never cross tenants. Other tenants -> NotFound.
* Any change bumps the target's token_version, so existing access tokens stop
  working immediately (risk R-01). Refresh tokens remain valid and the next
  refresh carries the new permissions.
* Lock-out guards: no removing your own admin role, and an organization always
  keeps at least one active administrator (race-free via a per-org advisory lock).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from domain.errors import Conflict, NotFound
from domain.policies.engine import Action, TargetRef
from domain.policies.permissions import Permission, RoleName
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import rbac as repo
from domain.repositories.rbac import UserAccess


@dataclass(frozen=True)
class RoleInfo:
    name: str
    description: str
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class PermissionInfo:
    name: str
    description: str


class RbacService:
    async def list_roles(self, session: AsyncSession, principal: Principal) -> list[RoleInfo]:
        POLICY.authorize(principal, Permission.RBAC_READ)
        return [RoleInfo(n, d, tuple(p)) for n, d, p in await repo.list_roles(session)]

    async def list_permissions(
        self, session: AsyncSession, principal: Principal
    ) -> list[PermissionInfo]:
        POLICY.authorize(principal, Permission.RBAC_READ)
        return [PermissionInfo(n, d) for n, d in await repo.list_permissions(session)]

    async def effective_permissions(
        self, session: AsyncSession, principal: Principal, user_id: uuid.UUID
    ) -> UserAccess:
        POLICY.authorize_action(
            principal, Action.READ_USER_PERMISSIONS, TargetRef(kind="user", id=user_id)
        )
        access = await repo.get_user_access(session, org_id=principal.org_id, user_id=user_id)
        if access is None:
            raise NotFound()
        return access

    async def assign_role(
        self,
        session: AsyncSession,
        principal: Principal,
        user_id: uuid.UUID,
        role: RoleName,
    ) -> UserAccess:
        POLICY.authorize(principal, Permission.ROLE_MANAGE)
        if not await repo.lock_user_in_org(session, org_id=principal.org_id, user_id=user_id):
            raise NotFound()
        if await repo.add_role(session, user_id=user_id, role=role, granted_by=principal.user_id):
            await repo.bump_token_version(session, org_id=principal.org_id, user_id=user_id)
        return await self._access(session, principal, user_id)

    async def revoke_role(
        self,
        session: AsyncSession,
        principal: Principal,
        user_id: uuid.UUID,
        role: RoleName,
    ) -> UserAccess:
        POLICY.authorize(principal, Permission.ROLE_MANAGE)
        if role is RoleName.ADMIN:
            if user_id == principal.user_id:
                raise Conflict("You cannot remove your own administrator role.")
            await ensure_admin_remains(session, org_id=principal.org_id, removing=user_id)
        if not await repo.lock_user_in_org(session, org_id=principal.org_id, user_id=user_id):
            raise NotFound()
        if await repo.remove_role(session, user_id=user_id, role=role):
            await repo.bump_token_version(session, org_id=principal.org_id, user_id=user_id)
        return await self._access(session, principal, user_id)

    async def _access(
        self, session: AsyncSession, principal: Principal, user_id: uuid.UUID
    ) -> UserAccess:
        access = await repo.get_user_access(session, org_id=principal.org_id, user_id=user_id)
        if access is None:
            raise NotFound()
        return access


async def ensure_admin_remains(
    session: AsyncSession, *, org_id: uuid.UUID, removing: uuid.UUID
) -> None:
    """Raise Conflict if removing ``removing`` would leave no active administrator.

    Takes the per-org admin guard lock first, so concurrent removals serialize and
    the count below sees every removal committed before ours.
    """
    await repo.lock_admin_guard(session, org_id=org_id)
    admins = await repo.active_admins(session, org_id=org_id)
    if removing in admins and len(admins) <= 1:
        raise Conflict("An organization must keep at least one active administrator.")
