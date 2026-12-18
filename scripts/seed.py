"""Seed fictional demo data (idempotent, deterministic for a given --seed/--as-of).

Org A "Acme Fictional Corp": 300 employees, 50 HR, 10 admins (360 users).
Org B "Globex Fictional Ltd": 20 employees, 2 HR, 1 admin (cross-tenant tests).
Every user has an employee record. Roles are additive: everyone holds `employee`;
HR users also hold `hr`, admins also hold `admin`.

Runs as the schema owner (MIGRATIONS_DATABASE_URL) and sets the tenant GUC per
organization, so it keeps working once RLS is enabled and forced (Phase 7).

Usage:  uv run python -m scripts.seed [--seed 42] [--as-of 2026-12-01]
"""

from __future__ import annotations

import argparse
import asyncio
import random
import secrets
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from argon2 import PasswordHasher
from faker import Faker
from sqlalchemy import func, insert, select, text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

from core.config import get_settings
from database.base import Base
from database.models import (
    AttendanceRecord,
    AttendanceStatus,
    Department,
    Employee,
    EmploymentStatus,
    LeaveRequest,
    LeaveStatus,
    LeaveType,
    Organization,
    OrgPolicy,
    Role,
    User,
    UserRole,
)
from database.session import set_tenant_context
from domain.policies.permissions import RoleName

BATCH_SIZE = 1000
ATTENDANCE_DAYS = 90


@dataclass(frozen=True)
class DemoUser:
    username: str
    full_name: str
    primary_role: RoleName


@dataclass(frozen=True)
class OrgSpec:
    name: str
    slug: str
    email_domain: str
    code_prefix: str
    departments: tuple[str, ...]
    hr_department: str
    admin_department: str
    employees: int
    hr: int
    admins: int
    demo_users: tuple[DemoUser, ...]


ORGS: tuple[OrgSpec, ...] = (
    OrgSpec(
        name="Acme Fictional Corp",
        slug="acme",
        email_domain="acme.example",
        code_prefix="ACME",
        departments=(
            "Engineering",
            "Product",
            "Sales",
            "Marketing",
            "Finance",
            "Human Resources",
            "Operations",
            "Customer Success",
            "Legal",
            "IT",
        ),
        hr_department="Human Resources",
        admin_department="IT",
        employees=300,
        hr=50,
        admins=10,
        demo_users=(
            DemoUser("alice.employee", "Alice Example", RoleName.EMPLOYEE),
            DemoUser("harry.hr", "Harry Example", RoleName.HR),
            DemoUser("ada.admin", "Ada Example", RoleName.ADMIN),
        ),
    ),
    OrgSpec(
        name="Globex Fictional Ltd",
        slug="globex",
        email_domain="globex.example",
        code_prefix="GLBX",
        departments=("Engineering", "Sales", "People", "IT"),
        hr_department="People",
        admin_department="IT",
        employees=20,
        hr=2,
        admins=1,
        demo_users=(
            DemoUser("gina.employee", "Gina Example", RoleName.EMPLOYEE),
            DemoUser("gus.hr", "Gus Example", RoleName.HR),
            DemoUser("greta.admin", "Greta Example", RoleName.ADMIN),
        ),
    ),
)

DESIGNATIONS: dict[RoleName, tuple[str, ...]] = {
    RoleName.EMPLOYEE: ("Associate", "Analyst", "Engineer", "Senior Engineer", "Specialist"),
    RoleName.HR: ("HR Generalist", "HR Business Partner", "Talent Specialist"),
    RoleName.ADMIN: ("Systems Administrator", "Platform Administrator"),
}


@dataclass
class SeedReport:
    orgs_created: list[str] = field(default_factory=list)
    orgs_skipped: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)


async def _insert_batches(
    conn: AsyncConnection, model: type[Base], rows: Sequence[dict[str, Any]]
) -> None:
    for start in range(0, len(rows), BATCH_SIZE):
        await conn.execute(insert(model), list(rows[start : start + BATCH_SIZE]))


def _weekdays_back(as_of: date, days: int) -> list[date]:
    return [d for d in (as_of - timedelta(days=i) for i in range(1, days + 1)) if d.weekday() < 5]


class _OrgSeeder:
    def __init__(
        self,
        *,
        spec: OrgSpec,
        rng: random.Random,
        fake: Faker,
        as_of: date,
        demo_hash: str,
        unusable_hash: str,
        role_ids: dict[str, int],
        leave_type_ids: list[int],
    ) -> None:
        self.spec = spec
        self.rng = rng
        self.fake = fake
        self.as_of = as_of
        self.demo_hash = demo_hash
        self.unusable_hash = unusable_hash
        self.role_ids = role_ids
        self.leave_type_ids = leave_type_ids
        self.org_id = uuid.UUID(int=rng.getrandbits(128), version=4)
        self.used_usernames: set[str] = {d.username for d in spec.demo_users}

    def _username(self, first: str, last: str) -> str:
        base = f"{first}.{last}".lower()
        base = "".join(c for c in base if c.isascii() and (c.isalnum() or c in "._-"))[:40]
        base = base.strip("._-") or "user"
        candidate, n = base, 1
        while candidate in self.used_usernames:
            n += 1
            candidate = f"{base}{n}"
        self.used_usernames.add(candidate)
        return candidate

    def _uuid(self) -> uuid.UUID:
        return uuid.UUID(int=self.rng.getrandbits(128), version=4)

    def build(self) -> dict[str, list[dict[str, Any]]]:
        spec, rng = self.spec, self.rng
        departments = [
            {
                "id": self._uuid(),
                "org_id": self.org_id,
                "name": name,
                "description": f"{name} department",
            }
            for name in spec.departments
        ]
        dept_by_name = {d["name"]: d["id"] for d in departments}

        # (primary role, count) -> people. Demo users are included in the counts.
        people: list[tuple[RoleName, str, str]] = []  # (role, username, full_name)
        for role, total in (
            (RoleName.EMPLOYEE, spec.employees),
            (RoleName.HR, spec.hr),
            (RoleName.ADMIN, spec.admins),
        ):
            demos = [d for d in spec.demo_users if d.primary_role is role]
            people.extend((role, d.username, d.full_name) for d in demos)
            for _ in range(total - len(demos)):
                first, last = self.fake.first_name(), self.fake.last_name()
                people.append((role, self._username(first, last), f"{first} {last}"))

        demo_names = {d.username for d in spec.demo_users}
        users: list[dict[str, Any]] = []
        user_roles: list[dict[str, Any]] = []
        employees: list[dict[str, Any]] = []
        general_depts = [
            d for d in spec.departments if d not in (spec.hr_department, spec.admin_department)
        ]

        for index, (role, username, full_name) in enumerate(people, start=1):
            user_id = self._uuid()
            users.append(
                {
                    "id": user_id,
                    "org_id": self.org_id,
                    "username": username,
                    "email": f"{username}@{spec.email_domain}",
                    "password_hash": self.demo_hash
                    if username in demo_names
                    else self.unusable_hash,
                    "is_active": True,
                }
            )
            user_roles.append({"user_id": user_id, "role_id": self.role_ids[RoleName.EMPLOYEE]})
            if role is not RoleName.EMPLOYEE:
                user_roles.append({"user_id": user_id, "role_id": self.role_ids[role]})

            if role is RoleName.HR:
                dept = spec.hr_department
            elif role is RoleName.ADMIN:
                dept = spec.admin_department
            else:
                dept = rng.choice(general_depts)
            employees.append(
                {
                    "id": self._uuid(),
                    "org_id": self.org_id,
                    "user_id": user_id,
                    "employee_code": f"{spec.code_prefix}-{index:05d}",
                    "full_name": full_name,
                    "department_id": dept_by_name[dept],
                    "designation": rng.choice(DESIGNATIONS[role]),
                    "manager_id": None,
                    "joining_date": self.as_of - timedelta(days=rng.randint(30, 3650)),
                    "employment_status": (
                        EmploymentStatus.PROBATION.value
                        if rng.random() < 0.05
                        else EmploymentStatus.ACTIVE.value
                    ),
                }
            )

        self._assign_managers(employees)
        hr_user_ids = [
            u["id"] for u, (role, _, _) in zip(users, people, strict=True) if role is RoleName.HR
        ]
        return {
            "departments": departments,
            "users": users,
            "user_roles": user_roles,
            "employees": self._order_by_hierarchy(employees),
            "attendance": self._attendance(employees),
            "leaves": self._leaves(employees, hr_user_ids),
        }

    def _assign_managers(self, employees: list[dict[str, Any]]) -> None:
        """Per department: one head (no manager), up to 3 leads under the head.

        Everyone else reports to a lead.
        """
        by_dept: dict[uuid.UUID, list[dict[str, Any]]] = {}
        for emp in employees:
            by_dept.setdefault(emp["department_id"], []).append(emp)
        for members in by_dept.values():
            head, rest = members[0], members[1:]
            leads = rest[:3]
            for lead in leads:
                lead["manager_id"] = head["id"]
            for emp in rest[3:]:
                emp["manager_id"] = self.rng.choice(leads)["id"]

    @staticmethod
    def _order_by_hierarchy(employees: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Managers must be inserted before their reports (composite FK is immediate)."""
        placed: set[uuid.UUID] = set()
        ordered: list[dict[str, Any]] = []
        pending = list(employees)
        while pending:
            ready = [e for e in pending if e["manager_id"] is None or e["manager_id"] in placed]
            if not ready:
                raise RuntimeError("manager hierarchy contains a cycle")
            ordered.extend(ready)
            placed.update(e["id"] for e in ready)
            pending = [e for e in pending if e["id"] not in placed]
        return ordered

    def _attendance(self, employees: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        days = _weekdays_back(self.as_of, ATTENDANCE_DAYS)
        for emp in employees:
            for day in days:
                if day < emp["joining_date"]:
                    continue
                roll = self.rng.random()
                if roll < 0.04:
                    status, check_in, check_out = AttendanceStatus.ABSENT, None, None
                else:
                    status = AttendanceStatus.REMOTE if roll < 0.30 else AttendanceStatus.PRESENT
                    start = datetime.combine(day, time(8, 0), UTC) + timedelta(
                        minutes=self.rng.randint(0, 90)
                    )
                    check_in = start
                    check_out = start + timedelta(hours=8, minutes=self.rng.randint(0, 90))
                rows.append(
                    {
                        "id": self._uuid(),
                        "org_id": self.org_id,
                        "employee_id": emp["id"],
                        "work_date": day,
                        "check_in": check_in,
                        "check_out": check_out,
                        "status": status.value,
                    }
                )
        return rows

    def _leaves(
        self, employees: list[dict[str, Any]], hr_user_ids: list[uuid.UUID]
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        decided_at = datetime.combine(self.as_of, time(12, 0), UTC)
        for emp in employees:
            cursor = self.as_of - timedelta(days=self.rng.randint(120, 200))
            for _ in range(self.rng.randint(0, 5)):
                start = cursor + timedelta(days=self.rng.randint(5, 30))
                end = start + timedelta(days=self.rng.randint(0, 4))
                cursor = end + timedelta(days=1)  # non-overlapping per employee
                status = self.rng.choice(
                    (
                        LeaveStatus.PENDING,
                        LeaveStatus.APPROVED,
                        LeaveStatus.APPROVED,
                        LeaveStatus.REJECTED,
                    )
                )
                deciders = [u for u in hr_user_ids if u != emp["user_id"]]
                decided = status in (LeaveStatus.APPROVED, LeaveStatus.REJECTED)
                rows.append(
                    {
                        "id": self._uuid(),
                        "org_id": self.org_id,
                        "employee_id": emp["id"],
                        "leave_type_id": self.rng.choice(self.leave_type_ids),
                        "start_date": start,
                        "end_date": end,
                        "reason": self.fake.sentence(nb_words=6),
                        "status": status.value,
                        "decided_by": self.rng.choice(deciders) if decided else None,
                        "decided_at": decided_at if decided else None,
                        "decision_note": "Reviewed" if decided else None,
                    }
                )
        return rows


def policy_documents(spec: OrgSpec, org_id: uuid.UUID, as_of: date) -> list[dict[str, Any]]:
    """Fictional, organization-specific policy documents (published version 1)."""
    effective = date(as_of.year, 1, 1)
    leave = f"""# {spec.name}: Leave Policy (v1)

- Annual leave: 18 days per calendar year. Casual leave: 6 days. Sick leave: 10 days.
- Unpaid leave is available on request and does not count against a quota.
- Submit requests in advance; a single request may cover at most 30 days and may not
  cross a calendar year.
- Requests are approved or rejected by HR. Nobody can approve their own request.
"""
    attendance = f"""# {spec.name}: Attendance Policy (v1)

- Core hours are 10:00-16:00 local time on working days.
- Remote work is recorded as `remote`; partial days as `half_day`.
- Attendance records can be viewed by the employee and by HR. They are read-only.
"""
    return [
        {"org_id": org_id, "kind": kind, "version": 1, "effective_from": effective, "body_md": body}
        for kind, body in (("leave", leave), ("attendance", attendance))
    ]


async def seed(
    conn: AsyncConnection,
    *,
    seed_value: int,
    as_of: date,
    demo_password: str | None,
) -> SeedReport:
    """Seed all organizations that do not exist yet. Caller owns the transaction."""
    report = SeedReport()
    hasher = PasswordHasher()
    # Demo users share one hash of the configured password; everyone else gets a hash
    # of a random secret nobody knows (valid format, unusable).
    unusable_hash = hasher.hash(secrets.token_urlsafe(32))
    demo_hash = hasher.hash(demo_password) if demo_password else unusable_hash

    role_ids = {r.name: r.id for r in (await conn.execute(select(Role.id, Role.name))).all()}
    leave_type_ids = list(
        (await conn.execute(select(LeaveType.id).order_by(LeaveType.id))).scalars()
    )
    if set(role_ids) != {r.value for r in RoleName} or not leave_type_ids:
        raise RuntimeError("reference data missing: run `alembic upgrade head` first")

    for position, spec in enumerate(ORGS):
        exists = await conn.scalar(select(func.count()).where(Organization.slug == spec.slug))
        if exists:
            report.orgs_skipped.append(spec.slug)
            continue

        rng = random.Random(f"{seed_value}:{spec.slug}")  # fictional data, not security
        fake = Faker()
        fake.seed_instance(seed_value + position)
        seeder = _OrgSeeder(
            spec=spec,
            rng=rng,
            fake=fake,
            as_of=as_of,
            demo_hash=demo_hash,
            unusable_hash=unusable_hash,
            role_ids=role_ids,
            leave_type_ids=leave_type_ids,
        )
        data = seeder.build()

        await conn.execute(
            insert(Organization),
            [{"id": seeder.org_id, "name": spec.name, "slug": spec.slug}],
        )
        await set_tenant_context(conn, org_id=seeder.org_id)
        await _insert_batches(conn, Department, data["departments"])
        await _insert_batches(conn, User, data["users"])
        await _insert_batches(conn, UserRole, data["user_roles"])
        await _insert_batches(conn, Employee, data["employees"])
        await _insert_batches(conn, AttendanceRecord, data["attendance"])
        await _insert_batches(conn, LeaveRequest, data["leaves"])
        await _insert_batches(conn, OrgPolicy, policy_documents(spec, seeder.org_id, as_of))
        report.orgs_created.append(spec.slug)
        for key, rows in data.items():
            report.counts[f"{spec.slug}.{key}"] = len(rows)
    return report


async def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed fictional HR demo data.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--as-of", type=date.fromisoformat, default=date.today())
    args = parser.parse_args(argv)

    settings = get_settings()
    password = (
        settings.seed_demo_password.get_secret_value() if settings.seed_demo_password else None
    )
    engine = create_async_engine(settings.migrations_db_url(), poolclass=NullPool)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("SET LOCAL statement_timeout = '120s'"))
            report = await seed(
                conn, seed_value=args.seed, as_of=args.as_of, demo_password=password
            )
    finally:
        await engine.dispose()

    for slug in report.orgs_skipped:
        print(f"skip   {slug}: already seeded")
    for slug in report.orgs_created:
        print(f"seeded {slug}")
    for key, count in sorted(report.counts.items()):
        print(f"  {key:<28} {count:>7}")
    if password is None:
        print("note: SEED_DEMO_PASSWORD not set; demo users have unusable passwords")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
