"""/api/v1/admin: roles, permissions, role assignment (tenant-scoped).

Route guards are a first line; the RbacService re-authorizes every call through
the central policy engine.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends

from app.api.dependencies.core import PrincipalDep, ServicesDep, SessionDep, require_permission
from app.schemas.rbac import PermissionResponse, RoleResponse, UserAccessResponse
from domain.policies.permissions import Permission, RoleName
from domain.principal import Principal

router = APIRouter(prefix="/admin", tags=["admin: rbac"])

RbacReader = Annotated[
    Principal, Depends(require_permission(Permission.RBAC_READ), scope="function")
]
RoleManager = Annotated[
    Principal, Depends(require_permission(Permission.ROLE_MANAGE), scope="function")
]


@router.get("/roles", response_model=list[RoleResponse])
async def list_roles(
    principal: RbacReader, services: ServicesDep, session: SessionDep
) -> list[RoleResponse]:
    roles = await services.rbac.list_roles(session, principal)
    return [
        RoleResponse(name=r.name, description=r.description, permissions=list(r.permissions))
        for r in roles
    ]


@router.get("/permissions", response_model=list[PermissionResponse])
async def list_permissions(
    principal: RbacReader, services: ServicesDep, session: SessionDep
) -> list[PermissionResponse]:
    permissions = await services.rbac.list_permissions(session, principal)
    return [PermissionResponse(name=p.name, description=p.description) for p in permissions]


@router.get("/users/{user_id}/permissions", response_model=UserAccessResponse)
async def user_permissions(
    user_id: uuid.UUID, principal: PrincipalDep, services: ServicesDep, session: SessionDep
) -> UserAccessResponse:
    # Self is always allowed; others need rbac:read. Decided by the policy rule.
    access = await services.rbac.effective_permissions(session, principal, user_id)
    return UserAccessResponse.from_access(access)


@router.put("/users/{user_id}/roles/{role}", response_model=UserAccessResponse)
async def assign_role(
    user_id: uuid.UUID,
    role: RoleName,
    principal: RoleManager,
    services: ServicesDep,
    session: SessionDep,
) -> UserAccessResponse:
    access = await services.rbac.assign_role(session, principal, user_id, role)
    return UserAccessResponse.from_access(access)


@router.delete("/users/{user_id}/roles/{role}", response_model=UserAccessResponse)
async def revoke_role(
    user_id: uuid.UUID,
    role: RoleName,
    principal: RoleManager,
    services: ServicesDep,
    session: SessionDep,
) -> UserAccessResponse:
    access = await services.rbac.revoke_role(session, principal, user_id, role)
    return UserAccessResponse.from_access(access)
