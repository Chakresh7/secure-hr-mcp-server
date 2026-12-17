"""HTTP DTOs for user administration. Never exposes password hashes or tokens."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Self

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, model_validator

from domain.services.user_service import UserRecord

# Mirrors the database CHECK constraint (no '@', so it cannot collide with an email).
USERNAME_PATTERN = r"^[a-z0-9][a-z0-9._-]{2,63}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class UserCreate(_Strict):
    username: str = Field(pattern=USERNAME_PATTERN)
    email: EmailStr = Field(max_length=254)
    password: SecretStr = Field(min_length=1, max_length=1024)


class UserUpdate(_Strict):
    username: str | None = Field(default=None, pattern=USERNAME_PATTERN)
    email: EmailStr | None = Field(default=None, max_length=254)

    @model_validator(mode="after")
    def _at_least_one(self) -> Self:
        if self.username is None and self.email is None:
            raise ValueError("provide at least one field to update")
        return self


class UserResponse(BaseModel):
    id: uuid.UUID
    username: str
    email: str
    is_active: bool
    roles: list[str]
    created_at: datetime
    last_login_at: datetime | None

    @classmethod
    def from_record(cls, record: UserRecord) -> UserResponse:
        return cls(
            id=record.id,
            username=record.username,
            email=record.email,
            is_active=record.is_active,
            roles=list(record.roles),
            created_at=record.created_at,
            last_login_at=record.last_login_at,
        )


class UserListResponse(BaseModel):
    items: list[UserResponse]
    next_cursor: str | None
