"""Minimal row factories (Core inserts) for integration tests."""

from __future__ import annotations

import secrets
import uuid
from datetime import date

from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from database.models import Department, Employee, Organization, User

# Format-valid argon2id-looking hash (never verified in schema tests).
FAKE_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"


def _suffix() -> str:
    return secrets.token_hex(3)


async def make_org(conn: AsyncConnection, slug: str | None = None) -> uuid.UUID:
    slug = slug or f"org-{_suffix()}"
    return (
        await conn.execute(
            insert(Organization).values(name=f"Org {slug}", slug=slug).returning(Organization.id)
        )
    ).scalar_one()


async def make_user(
    conn: AsyncConnection,
    org_id: uuid.UUID,
    username: str | None = None,
    email: str | None = None,
) -> uuid.UUID:
    username = username or f"user.{_suffix()}"
    return (
        await conn.execute(
            insert(User)
            .values(
                org_id=org_id,
                username=username,
                email=email or f"{username}@example.test",
                password_hash=FAKE_HASH,
            )
            .returning(User.id)
        )
    ).scalar_one()


async def make_department(
    conn: AsyncConnection, org_id: uuid.UUID, name: str | None = None
) -> uuid.UUID:
    return (
        await conn.execute(
            insert(Department)
            .values(org_id=org_id, name=name or f"Dept {_suffix()}")
            .returning(Department.id)
        )
    ).scalar_one()


async def make_employee(
    conn: AsyncConnection,
    org_id: uuid.UUID,
    department_id: uuid.UUID,
    *,
    user_id: uuid.UUID | None = None,
    manager_id: uuid.UUID | None = None,
    code: str | None = None,
) -> uuid.UUID:
    return (
        await conn.execute(
            insert(Employee)
            .values(
                org_id=org_id,
                department_id=department_id,
                user_id=user_id,
                manager_id=manager_id,
                employee_code=code or f"T-{_suffix().upper()}",
                full_name="Test Person",
                designation="Tester",
                joining_date=date(2024, 1, 15),
            )
            .returning(Employee.id)
        )
    ).scalar_one()
