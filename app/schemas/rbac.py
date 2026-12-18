"""HTTP DTOs for roles and permissions."""

from __future__ import annotations

import uuid

from pydantic import BaseModel

from domain.repositories.rbac import UserAccess


class RoleResponse(BaseModel):
    name: str
    description: str
    permissions: list[str]


class PermissionResponse(BaseModel):
    name: str
    description: str


class UserAccessResponse(BaseModel):
    user_id: uuid.UUID
    roles: list[str]
    permissions: list[str]

    @classmethod
    def from_access(cls, access: UserAccess) -> UserAccessResponse:
        return cls(
            user_id=access.user_id,
            roles=list(access.roles),
            permissions=list(access.permissions),
        )
