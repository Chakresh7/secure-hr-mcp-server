"""User administration, tenant-scoped from day one (ADR-14).

Every query is scoped through ``apply_scope`` with a grant from the policy engine
(ORG for user management, SELF for one's own account); a user in another organization is
indistinguishable from a missing one (NotFound). The permission check happens here
as well as in the route (defense in depth).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.selectable import ScalarSelect

from core.passwords import PasswordHasherService, PasswordPolicyError, validate_new_password
from core.security import utc_now
from database.models import Role, User, UserRole
from domain.errors import Conflict, InvalidArgument
from domain.policies.engine import Action, Scope, TargetRef
from domain.policies.permissions import RoleName
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import tokens as token_repo
from domain.repositories.scoping import apply_scope
from domain.services.rbac_service import ensure_admin_remains
from domain.services.scoped import not_in_scope

MAX_PAGE_SIZE = 100


@dataclass(frozen=True)
class UserRecord:
    id: uuid.UUID
    org_id: uuid.UUID
    username: str
    email: str
    is_active: bool
    roles: tuple[str, ...]
    created_at: datetime
    last_login_at: datetime | None


@dataclass(frozen=True)
class UserPage:
    items: tuple[UserRecord, ...]
    next_after: str | None


def _roles_subquery() -> ScalarSelect[Any]:
    return (
        select(func.coalesce(func.array_agg(Role.name.distinct()), []))
        .select_from(UserRole)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id == User.id)
        .scalar_subquery()
    )


def _base_query(principal: Principal, scope: Scope) -> Select[User, Any]:
    return apply_scope(select(User, _roles_subquery().label("roles")), User, principal, scope)


def _record(user: User, roles: Sequence[str]) -> UserRecord:
    return UserRecord(
        id=user.id,
        org_id=user.org_id,
        username=user.username,
        email=user.email,
        is_active=user.is_active,
        roles=tuple(sorted(roles)),
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


class UserService:
    def __init__(self, hasher: PasswordHasherService) -> None:
        self._hasher = hasher

    async def get_self(self, session: AsyncSession, principal: Principal) -> UserRecord:
        """A principal can always read its own account (SELF scope, no permission)."""
        grant = POLICY.authorize_action(principal, Action.READ_OWN_ACCOUNT)
        return await self._get(session, principal, grant.scope, principal.user_id)

    async def create_user(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        username: str,
        email: str,
        password: str,
    ) -> UserRecord:
        grant = POLICY.authorize_action(principal, Action.MANAGE_USERS)
        try:
            validate_new_password(password, username=username, email=email)
        except PasswordPolicyError as exc:
            raise InvalidArgument(str(exc)) from exc
        password_hash = await asyncio.to_thread(self._hasher.hash, password)

        try:
            async with session.begin_nested():
                user_id = (
                    await session.execute(
                        insert(User)
                        .values(
                            org_id=principal.org_id,
                            username=username,
                            email=email,
                            password_hash=password_hash,
                        )
                        .returning(User.id)
                    )
                ).scalar_one()
        except IntegrityError as exc:
            # Global uniqueness (ADR-11). Deliberately generic message.
            raise Conflict("Username or email is already in use.") from exc

        # New accounts get only the base `employee` role. Elevated roles are granted
        # explicitly through the role:manage API (Phase 4).
        employee_role_id = (
            await session.execute(select(Role.id).where(Role.name == RoleName.EMPLOYEE.value))
        ).scalar_one()
        await session.execute(
            insert(UserRole).values(
                user_id=user_id, role_id=employee_role_id, granted_by=principal.user_id
            )
        )
        return await self._get(session, principal, grant.scope, user_id)

    async def list_users(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        limit: int,
        after_username: str | None = None,
        active: bool | None = None,
    ) -> UserPage:
        grant = POLICY.authorize_action(principal, Action.MANAGE_USERS)
        limit = max(1, min(limit, MAX_PAGE_SIZE))
        query = _base_query(principal, grant.scope).order_by(User.username).limit(limit + 1)
        if after_username is not None:
            query = query.where(User.username > after_username)
        if active is not None:
            query = query.where(User.is_active.is_(active))
        rows = (await session.execute(query)).all()
        items = tuple(_record(user, roles) for user, roles in rows[:limit])
        next_after = items[-1].username if len(rows) > limit else None
        return UserPage(items=items, next_after=next_after)

    async def get_user(
        self, session: AsyncSession, principal: Principal, user_id: uuid.UUID
    ) -> UserRecord:
        grant = POLICY.authorize_action(
            principal, Action.MANAGE_USERS, TargetRef(kind="user", id=user_id)
        )
        return await self._get(session, principal, grant.scope, user_id)

    async def update_user(
        self,
        session: AsyncSession,
        principal: Principal,
        user_id: uuid.UUID,
        *,
        username: str | None = None,
        email: str | None = None,
    ) -> UserRecord:
        target = TargetRef(kind="user", id=user_id)
        grant = POLICY.authorize_action(principal, Action.MANAGE_USERS, target)
        values = {k: v for k, v in {"username": username, "email": email}.items() if v is not None}
        if not values:
            raise InvalidArgument("Nothing to update.")
        try:
            async with session.begin_nested():
                stmt = apply_scope(update(User), User, principal, grant.scope)
                result = await session.execute(stmt.where(User.id == user_id).values(**values))
        except IntegrityError as exc:
            raise Conflict("Username or email is already in use.") from exc
        if result.rowcount == 0:  # type: ignore[attr-defined]
            raise not_in_scope(principal, Action.MANAGE_USERS, target)
        return await self._get(session, principal, grant.scope, user_id)

    async def disable_user(
        self, session: AsyncSession, principal: Principal, user_id: uuid.UUID
    ) -> UserRecord:
        """Disable an account and invalidate all of its tokens immediately (R-01)."""
        target = TargetRef(kind="user", id=user_id)
        grant = POLICY.authorize_action(principal, Action.MANAGE_USERS, target)
        if user_id == principal.user_id:
            raise Conflict("You cannot disable your own account.")
        # Never leave the organization without an active administrator (race-free).
        await ensure_admin_remains(session, principal=principal, removing=user_id)
        stmt = apply_scope(update(User), User, principal, grant.scope)
        result = await session.execute(
            stmt.where(User.id == user_id).values(
                is_active=False, token_version=User.token_version + 1
            )
        )
        if result.rowcount == 0:  # type: ignore[attr-defined]
            raise not_in_scope(principal, Action.MANAGE_USERS, target)
        await token_repo.revoke_all_for_user(session, user_id, utc_now())
        return await self._get(session, principal, grant.scope, user_id)

    async def _get(
        self, session: AsyncSession, principal: Principal, scope: Scope, user_id: uuid.UUID
    ) -> UserRecord:
        query = _base_query(principal, scope).where(User.id == user_id)
        row = (await session.execute(query)).one_or_none()
        if row is None:
            raise not_in_scope(principal, Action.MANAGE_USERS, TargetRef(kind="user", id=user_id))
        user, roles = row
        return _record(user, roles)
