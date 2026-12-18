from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from core.config import Environment, Settings

APP_URL = "postgresql+asyncpg://hr_app:app-secret-pw@localhost:5432/hr"
OWNER_URL = "postgresql+asyncpg://hr_owner:owner-secret-pw@localhost:5432/hr"


def make(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "environment": Environment.TEST,
        "database_url": APP_URL,
        "migrations_database_url": OWNER_URL,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


def test_valid_settings() -> None:
    settings = make()
    assert settings.runtime_db_url().username == "hr_app"
    assert settings.migrations_db_url().username == "hr_owner"


def test_secrets_never_appear_in_repr() -> None:
    text = repr(make(seed_demo_password="demo-password-123"))
    assert "app-secret-pw" not in text
    assert "owner-secret-pw" not in text
    assert "demo-password-123" not in text


def test_rejects_non_asyncpg_driver() -> None:
    with pytest.raises(ValidationError, match="asyncpg"):
        make(database_url="postgresql://hr_app:x@localhost/hr")


@pytest.mark.parametrize("env", [Environment.TEST, Environment.STAGING, Environment.PRODUCTION])
def test_rejects_superuser_runtime_outside_dev(env: Environment) -> None:
    with pytest.raises(ValidationError, match="superuser"):
        make(environment=env, database_url="postgresql+asyncpg://postgres:x@localhost/hr")


def test_dev_allows_superuser_runtime() -> None:
    make(environment=Environment.DEV, database_url="postgresql+asyncpg://postgres:x@localhost/hr")


def test_rejects_owner_as_runtime_role_outside_dev() -> None:
    with pytest.raises(ValidationError, match="non-owner"):
        make(database_url=OWNER_URL)


def test_rejects_short_demo_password() -> None:
    with pytest.raises(ValidationError, match="SEED_DEMO_PASSWORD"):
        make(seed_demo_password="short")


def test_validation_errors_do_not_leak_urls() -> None:
    with pytest.raises(ValidationError) as info:
        make(database_url="postgresql+asyncpg://postgres:leaky-pass@localhost/hr")
    assert "leaky-pass" not in str(info.value)
