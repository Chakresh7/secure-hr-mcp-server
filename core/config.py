"""Application settings loaded from environment variables (pydantic-settings).

Secrets are typed as ``SecretStr`` so they never appear in reprs or logs. Validation
fails fast on unsafe configurations outside ``dev``. Error messages never include
URLs or secret values.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url


class Environment(StrEnum):
    DEV = "dev"
    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"


#: Role names that must never be used by the runtime application outside dev.
_FORBIDDEN_RUNTIME_USERS = frozenset({"postgres"})
_REQUIRED_DRIVER = "postgresql+asyncpg"
_MIN_DEMO_PASSWORD_LENGTH = 12


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: Environment = Environment.DEV

    # Runtime connection: least-privilege role (hr_app), subject to RLS.
    database_url: SecretStr
    # Migration/seed connection: schema owner role (hr_owner).
    migrations_database_url: SecretStr

    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=5, ge=0, le=100)
    db_pool_timeout_s: float = Field(default=10.0, gt=0, le=120)
    db_echo: bool = False

    # Password for the named demo users created by scripts/seed.py. Optional: without
    # it, demo users get an unusable password.
    seed_demo_password: SecretStr | None = None

    @property
    def is_dev(self) -> bool:
        return self.environment is Environment.DEV

    def runtime_db_url(self) -> URL:
        return make_url(self.database_url.get_secret_value())

    def migrations_db_url(self) -> URL:
        return make_url(self.migrations_database_url.get_secret_value())

    @model_validator(mode="after")
    def _validate_security(self) -> Self:
        runtime = self.runtime_db_url()
        migrations = self.migrations_db_url()

        for name, url in (("DATABASE_URL", runtime), ("MIGRATIONS_DATABASE_URL", migrations)):
            if url.drivername != _REQUIRED_DRIVER:
                raise ValueError(f"{name} must use the '{_REQUIRED_DRIVER}' driver")
            if not url.username:
                raise ValueError(f"{name} must specify a database user")

        if not self.is_dev:
            if runtime.username in _FORBIDDEN_RUNTIME_USERS:
                raise ValueError("DATABASE_URL must not use a superuser outside dev")
            if runtime.username == migrations.username:
                raise ValueError(
                    "DATABASE_URL must use a different (non-owner) role than "
                    "MIGRATIONS_DATABASE_URL outside dev; RLS does not bind table owners"
                )

        if (
            self.seed_demo_password is not None
            and len(self.seed_demo_password.get_secret_value()) < _MIN_DEMO_PASSWORD_LENGTH
        ):
            raise ValueError(
                f"SEED_DEMO_PASSWORD must be at least {_MIN_DEMO_PASSWORD_LENGTH} characters"
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton. Tests call ``get_settings.cache_clear()``."""
    return Settings()  # values come from the environment
