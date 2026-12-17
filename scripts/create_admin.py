"""Bootstrap an administrator account (first admin of an organization).

Runs as the schema owner (MIGRATIONS_DATABASE_URL), sets the tenant context, and
grants the `employee` + `admin` roles. The password is read from the
CREATE_ADMIN_PASSWORD environment variable or prompted for (never an argument, so
it cannot leak into shell history or process listings).

Usage:  uv run python -m scripts.create_admin --org acme --username root.admin \
            --email root.admin@acme.example
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from collections.abc import Sequence

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

from core.config import get_settings
from core.passwords import PasswordHasherService, PasswordPolicyError, validate_new_password
from database.models import Organization, Role, User, UserRole
from database.session import set_tenant_context
from domain.policies.permissions import RoleName


async def create_admin(
    conn: AsyncConnection,
    *,
    org_slug: str,
    username: str,
    email: str,
    password: str,
    hasher: PasswordHasherService,
) -> str:
    validate_new_password(password, username=username, email=email)
    org_id = (
        await conn.execute(select(Organization.id).where(Organization.slug == org_slug))
    ).scalar_one_or_none()
    if org_id is None:
        raise LookupError(f"organization '{org_slug}' does not exist")
    await set_tenant_context(conn, org_id=org_id)

    user_id = (
        await conn.execute(
            insert(User)
            .values(
                org_id=org_id,
                username=username,
                email=email,
                password_hash=hasher.hash(password),
            )
            .returning(User.id)
        )
    ).scalar_one()
    role_ids = (
        await conn.execute(
            select(Role.id).where(Role.name.in_([RoleName.EMPLOYEE.value, RoleName.ADMIN.value]))
        )
    ).scalars()
    await conn.execute(insert(UserRole), [{"user_id": user_id, "role_id": r} for r in role_ids])
    return str(user_id)


async def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create an administrator account.")
    parser.add_argument("--org", required=True, help="organization slug")
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args(argv)

    password = os.environ.get("CREATE_ADMIN_PASSWORD") or getpass.getpass("Password: ")
    settings = get_settings()
    hasher = PasswordHasherService.from_settings(settings)
    engine = create_async_engine(settings.migrations_db_url(), poolclass=NullPool)
    try:
        async with engine.begin() as conn:
            user_id = await create_admin(
                conn,
                org_slug=args.org,
                username=args.username,
                email=args.email,
                password=password,
                hasher=hasher,
            )
    except (PasswordPolicyError, LookupError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except IntegrityError:
        print("error: username or email already exists, or the format is invalid", file=sys.stderr)
        return 2
    finally:
        await engine.dispose()
    print(f"created admin {args.username} ({user_id})")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
