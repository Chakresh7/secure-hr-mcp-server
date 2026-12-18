"""Schema integrity: uniqueness, tenant-consistent foreign keys, CHECK constraints."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from tests.support.factories import make_department, make_employee, make_org, make_user
from tests.support.sql import (
    CHECK_VIOLATION,
    FOREIGN_KEY_VIOLATION,
    UNIQUE_VIOLATION,
    expect_sqlstate,
    scalar,
)

pytestmark = pytest.mark.integration


async def test_username_and_email_are_globally_unique(db: AsyncConnection) -> None:
    org_a, org_b = await make_org(db), await make_org(db)
    await make_user(db, org_a, username="dup.user", email="dup@example.test")

    insert_user = (
        "INSERT INTO users (org_id, username, email, password_hash) "
        "VALUES (:org, :u, :e, repeat('x', 32))"
    )
    # Same username in ANOTHER org is still rejected (ADR-11: login has no org selector).
    await expect_sqlstate(
        db, UNIQUE_VIOLATION, insert_user, {"org": org_b, "u": "dup.user", "e": "o@example.test"}
    )
    # citext: uniqueness is case-insensitive.
    await expect_sqlstate(
        db, UNIQUE_VIOLATION, insert_user, {"org": org_b, "u": "DUP.USER", "e": "p@example.test"}
    )
    await expect_sqlstate(
        db, UNIQUE_VIOLATION, insert_user, {"org": org_b, "u": "other", "e": "DUP@example.test"}
    )


async def test_codes_and_department_names_are_unique_per_org(db: AsyncConnection) -> None:
    org_a, org_b = await make_org(db), await make_org(db)
    dept_a = await make_department(db, org_a, name="Engineering")
    dept_b = await make_department(db, org_b, name="Engineering")  # same name, other org: ok

    await make_employee(db, org_a, dept_a, code="EMP-001")
    await make_employee(db, org_b, dept_b, code="EMP-001")  # same code, other org: ok

    await expect_sqlstate(
        db,
        UNIQUE_VIOLATION,
        "INSERT INTO departments (org_id, name) VALUES (:org, 'Engineering')",
        {"org": org_a},
    )
    await expect_sqlstate(
        db,
        UNIQUE_VIOLATION,
        "INSERT INTO employees (org_id, department_id, employee_code, full_name, designation, "
        "joining_date) VALUES (:org, :dept, 'EMP-001', 'X', 'Y', '2024-01-01')",
        {"org": org_a, "dept": dept_a},
    )


async def test_user_links_to_at_most_one_employee(db: AsyncConnection) -> None:
    org = await make_org(db)
    dept = await make_department(db, org)
    user = await make_user(db, org)
    await make_employee(db, org, dept, user_id=user)

    await expect_sqlstate(
        db,
        UNIQUE_VIOLATION,
        "INSERT INTO employees (org_id, department_id, user_id, employee_code, full_name, "
        "designation, joining_date) VALUES (:org, :dept, :user, 'EMP-999', 'X', 'Y', '2024-01-01')",
        {"org": org, "dept": dept, "user": user},
    )


@pytest.mark.parametrize("link", ["department_id", "manager_id", "user_id"])
async def test_employee_cannot_link_to_another_tenant(db: AsyncConnection, link: str) -> None:
    org_a, org_b = await make_org(db), await make_org(db)
    dept_a, dept_b = await make_department(db, org_a), await make_department(db, org_b)
    foreign = {
        "department_id": dept_b,
        "manager_id": await make_employee(db, org_b, dept_b),
        "user_id": await make_user(db, org_b),
    }
    values = {"department_id": dept_a, "manager_id": None, "user_id": None}
    values[link] = foreign[link]

    await expect_sqlstate(
        db,
        FOREIGN_KEY_VIOLATION,
        "INSERT INTO employees (org_id, department_id, manager_id, user_id, employee_code, "
        "full_name, designation, joining_date) "
        "VALUES (:org, :department_id, :manager_id, :user_id, 'EMP-X1', 'X', 'Y', '2024-01-01')",
        {"org": org_a, **values},
    )


async def test_leave_decider_must_be_in_same_tenant(db: AsyncConnection) -> None:
    org_a, org_b = await make_org(db), await make_org(db)
    employee = await make_employee(db, org_a, await make_department(db, org_a))
    outsider = await make_user(db, org_b)

    await expect_sqlstate(
        db,
        FOREIGN_KEY_VIOLATION,
        "INSERT INTO leave_requests (org_id, employee_id, leave_type_id, start_date, end_date, "
        "status, decided_by, decided_at) VALUES (:org, :emp, "
        "(SELECT id FROM leave_types WHERE code = 'annual'), '2026-01-05', '2026-01-06', "
        "'approved', :decider, now())",
        {"org": org_a, "emp": employee, "decider": outsider},
    )


async def test_check_constraints(db: AsyncConnection) -> None:
    org = await make_org(db)
    dept = await make_department(db, org)
    employee = await make_employee(db, org, dept)
    params = {"org": org, "emp": employee, "dept": dept}
    leave = (
        "INSERT INTO leave_requests (org_id, employee_id, leave_type_id, start_date, end_date, "
        "status, decided_by, decided_at) VALUES (:org, :emp, "
        "(SELECT id FROM leave_types WHERE code = 'annual'), {start}, {end}, {status}, NULL, NULL)"
    )

    # Leave ends before it starts.
    await expect_sqlstate(
        db,
        CHECK_VIOLATION,
        leave.format(start="'2026-01-10'", end="'2026-01-09'", status="'pending'"),
        params,
    )
    # Approved without recording who decided.
    await expect_sqlstate(
        db,
        CHECK_VIOLATION,
        leave.format(start="'2026-01-10'", end="'2026-01-10'", status="'approved'"),
        params,
    )
    # Check-out before check-in.
    await expect_sqlstate(
        db,
        CHECK_VIOLATION,
        "INSERT INTO attendance_records (org_id, employee_id, work_date, check_in, check_out, "
        "status) VALUES (:org, :emp, '2026-01-05', '2026-01-05 17:00+00', "
        "'2026-01-05 09:00+00', 'present')",
        params,
    )
    # Employee cannot be their own manager.
    await expect_sqlstate(
        db, CHECK_VIOLATION, "UPDATE employees SET manager_id = id WHERE id = :emp", params
    )
    # A username containing '@' could collide with an email at login time.
    await expect_sqlstate(
        db,
        CHECK_VIOLATION,
        "INSERT INTO users (org_id, username, email, password_hash) "
        "VALUES (:org, 'a@b', 'ab@example.test', repeat('x', 32))",
        params,
    )


async def test_updated_at_trigger(db: AsyncConnection) -> None:
    org = await make_org(db)
    user = await make_user(db, org)
    await db.execute(
        text("UPDATE users SET updated_at = '2000-01-01' WHERE id = :id"), {"id": user}
    )
    # The trigger overrides any explicit value with the transaction timestamp.
    assert await scalar(db, "SELECT updated_at = now() FROM users WHERE id = :id", {"id": user})
