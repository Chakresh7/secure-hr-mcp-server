"""HTTP DTOs for authentication. Secrets are SecretStr so they never appear in reprs."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(_Strict):
    username: str = Field(min_length=1, max_length=254, description="Username or email")
    # Generous upper bound on login (policy limits apply when a password is set).
    password: SecretStr = Field(min_length=1, max_length=1024)


class RefreshRequest(_Strict):
    refresh_token: SecretStr = Field(min_length=10, max_length=256)


class LogoutRequest(_Strict):
    refresh_token: SecretStr = Field(min_length=10, max_length=256)


class ChangePasswordRequest(_Strict):
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    new_password: SecretStr = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"  # noqa: S105 (OAuth token type)
    expires_in: int
    refresh_token: str
    refresh_token_expires_in: int


class MeResponse(BaseModel):
    user_id: uuid.UUID
    org_id: uuid.UUID
    employee_id: uuid.UUID | None
    username: str
    email: str
    roles: list[str]
    permissions: list[str]
