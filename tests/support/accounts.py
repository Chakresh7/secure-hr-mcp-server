"""Committed test accounts (org, user, roles, employee) for API-level tests."""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import date

from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from core.passwords import PasswordHasherService
from database.models import Department, Employee, Organization, Role, User, UserRole
from database.session import set_tenant_context

DEFAULT_PASSWORD = "Unit-Test-Passphrase-42"

#: Fast argon2 parameters: tests only (Settings forbids them in staging/production).
FAST_HASHER = PasswordHasherService(time_cost=1, memory_kib=8192, parallelism=1)


@dataclass(frozen=True)
class Org:
    id: uuid.UUID
    slug: str
    department_id: uuid.UUID


@dataclass(frozen=True)
class Account:
    user_id: uuid.UUID
    org_id: uuid.UUID
    employee_id: uuid.UUID
    username: str
    email: str
    password: str


async def create_org(engine: AsyncEngine, slug: str | None = None) -> Org:
    slug = slug or f"org-{secrets.token_hex(4)}"
    async with engine.begin() as conn:
        org_id = (
            await conn.execute(
                insert(Organization)
                .values(name=f"Org {slug}", slug=slug)
                .returning(Organization.id)
            )
        ).scalar_one()
        await set_tenant_context(conn, org_id=org_id)
        dept_id = (
            await conn.execute(
                insert(Department).values(org_id=org_id, name="General").returning(Department.id)
            )
        ).scalar_one()
    return Org(org_id, slug, dept_id)


async def create_account(
    engine: AsyncEngine,
    org: Org,
    *,
    roles: tuple[str, ...] = ("employee",),
    password: str = DEFAULT_PASSWORD,
    active: bool = True,
    username: str | None = None,
) -> Account:
    username = username or f"u{secrets.token_hex(5)}"
    email = f"{username}@{org.slug}.example"
    async with engine.begin() as conn:
        await set_tenant_context(conn, org_id=org.id)
        user_id = (
            await conn.execute(
                insert(User)
                .values(
                    org_id=org.id,
                    username=username,
                    email=email,
                    password_hash=FAST_HASHER.hash(password),
                    is_active=active,
                )
                .returning(User.id)
            )
        ).scalar_one()
        role_ids = (await conn.execute(select(Role.id).where(Role.name.in_(roles)))).scalars().all()
        assert len(role_ids) == len(roles), f"unknown role in {roles}"
        if role_ids:
            await conn.execute(
                insert(UserRole), [{"user_id": user_id, "role_id": r} for r in role_ids]
            )
        employee_id = (
            await conn.execute(
                insert(Employee)
                .values(
                    org_id=org.id,
                    user_id=user_id,
                    department_id=org.department_id,
                    employee_code=f"E-{secrets.token_hex(4).upper()}",
                    full_name=f"Test {username}",
                    designation="Tester",
                    joining_date=date(2024, 1, 1),
                )
                .returning(Employee.id)
            )
        ).scalar_one()
    return Account(user_id, org.id, employee_id, username, email, password)


async def set_active(
    engine: AsyncEngine, user_id: uuid.UUID, active: bool, org_id: uuid.UUID | None = None
) -> None:
    async with engine.begin() as conn:
        if org_id is not None:
            await set_tenant_context(conn, org_id=org_id)
        await conn.execute(update(User).where(User.id == user_id).values(is_active=active))
