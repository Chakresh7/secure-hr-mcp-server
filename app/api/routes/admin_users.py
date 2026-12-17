"""/api/v1/admin/users: tenant-scoped user administration (user:manage)."""

from __future__ import annotations

import base64
import binascii
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.api.dependencies.core import ServicesDep, SessionDep, require_permission
from app.schemas.users import UserCreate, UserListResponse, UserResponse, UserUpdate
from domain.errors import InvalidArgument
from domain.policies.permissions import Permission
from domain.principal import Principal

router = APIRouter(prefix="/admin/users", tags=["admin: users"])

AdminDep = Annotated[
    Principal, Depends(require_permission(Permission.USER_MANAGE), scope="function")
]


def _encode_cursor(username: str) -> str:
    return base64.urlsafe_b64encode(username.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> str:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        # validate=True: reject non-alphabet characters instead of silently dropping them.
        value = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        decoded = value.decode("utf-8")
    except (binascii.Error, UnicodeError, ValueError) as exc:
        raise InvalidArgument("Invalid cursor.") from exc
    if not decoded:
        raise InvalidArgument("Invalid cursor.")
    return decoded


@router.post("", status_code=status.HTTP_201_CREATED, response_model=UserResponse)
async def create_user(
    body: UserCreate, principal: AdminDep, services: ServicesDep, session: SessionDep
) -> UserResponse:
    record = await services.users.create_user(
        session,
        principal,
        username=body.username,
        email=str(body.email),
        password=body.password.get_secret_value(),
    )
    return UserResponse.from_record(record)


@router.get("", response_model=UserListResponse)
async def list_users(
    *,
    principal: AdminDep,
    services: ServicesDep,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    active: bool | None = None,
) -> UserListResponse:
    page = await services.users.list_users(
        session,
        principal,
        limit=limit,
        after_username=_decode_cursor(cursor) if cursor else None,
        active=active,
    )
    return UserListResponse(
        items=[UserResponse.from_record(r) for r in page.items],
        next_cursor=_encode_cursor(page.next_after) if page.next_after else None,
    )


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: uuid.UUID, principal: AdminDep, services: ServicesDep, session: SessionDep
) -> UserResponse:
    return UserResponse.from_record(await services.users.get_user(session, principal, user_id))


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    principal: AdminDep,
    services: ServicesDep,
    session: SessionDep,
) -> UserResponse:
    record = await services.users.update_user(
        session,
        principal,
        user_id,
        username=body.username,
        email=str(body.email) if body.email is not None else None,
    )
    return UserResponse.from_record(record)


@router.post("/{user_id}/disable", response_model=UserResponse)
async def disable_user(
    user_id: uuid.UUID, principal: AdminDep, services: ServicesDep, session: SessionDep
) -> UserResponse:
    return UserResponse.from_record(await services.users.disable_user(session, principal, user_id))
