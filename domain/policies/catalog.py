"""Startup check: the database catalogue must match the code exactly.

Code decides which permissions and roles exist, and which permissions each role
grants (ROLE_MATRIX, changed only together with a reviewed migration). If the
database differs (missing/extra permission, unknown role, changed mapping), the
service refuses to start instead of running with an unexpected privilege model.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from domain.policies.permissions import ROLE_MATRIX, Permission, RoleName


class CatalogDriftError(RuntimeError):
    pass


async def verify_catalog(session: AsyncSession) -> None:
    db_permissions = set((await session.execute(text("SELECT name FROM permissions"))).scalars())
    db_roles = set((await session.execute(text("SELECT name FROM roles"))).scalars())
    rows = (
        await session.execute(
            text(
                "SELECT r.name AS role, p.name AS permission FROM role_permissions rp "
                "JOIN roles r ON r.id = rp.role_id JOIN permissions p ON p.id = rp.permission_id"
            )
        )
    ).all()
    db_matrix: dict[str, set[str]] = {role: set() for role in db_roles}
    for row in rows:
        db_matrix[row.role].add(row.permission)

    problems: list[str] = []
    code_permissions = {p.value for p in Permission}
    if extra := db_permissions - code_permissions:
        problems.append(f"unknown permissions in database: {sorted(extra)}")
    if missing := code_permissions - db_permissions:
        problems.append(f"permissions missing from database: {sorted(missing)}")
    code_roles = {r.value for r in RoleName}
    if db_roles != code_roles:
        problems.append(f"roles differ: database={sorted(db_roles)} code={sorted(code_roles)}")
    for role, permissions in ROLE_MATRIX.items():
        expected = {p.value for p in permissions}
        actual = db_matrix.get(role.value, set())
        if actual != expected:
            problems.append(
                f"role '{role.value}' grants differ: "
                f"extra={sorted(actual - expected)} missing={sorted(expected - actual)}"
            )
    if problems:
        raise CatalogDriftError("; ".join(problems))
