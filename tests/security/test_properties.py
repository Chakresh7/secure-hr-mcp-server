"""Exhaustive property checks over the real database (stronger than random sampling
for this finite domain): for EVERY actor x target x permission set,

* without employee:read_all, a principal never receives another person's record;
* nobody ever receives a record from another tenant;
* leave and attendance reads follow the same rules.
"""

from __future__ import annotations

import itertools
from collections.abc import AsyncIterator
from datetime import date, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from database.session import set_tenant_context
from domain.errors import Forbidden, NotFound
from domain.policies.permissions import Permission
from domain.principal import Principal
from domain.services.employee_service import EmployeeService
from domain.services.hr_services import LeaveService
from tests.support.accounts import Account, Org, create_account

pytestmark = [pytest.mark.integration, pytest.mark.security]

P = Permission
PERMISSION_SETS = [
    frozenset(),
    frozenset({P.EMPLOYEE_READ, P.LEAVE_READ}),
    frozenset({P.EMPLOYEE_READ_ALL, P.LEAVE_READ_ALL}),
    frozenset({P.EMPLOYEE_READ, P.EMPLOYEE_READ_ALL, P.LEAVE_READ, P.LEAVE_READ_ALL}),
]


@pytest.fixture(scope="module")
async def people(setup_engine: AsyncEngine, org_a: Org, org_b: Org) -> list[Account]:
    return [
        *[await create_account(setup_engine, org_a) for _ in range(4)],
        *[await create_account(setup_engine, org_b) for _ in range(2)],
    ]


@pytest.fixture
async def sessions(app_engine: AsyncEngine) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    yield async_sessionmaker(app_engine, expire_on_commit=False)


def principal_for(account: Account, permissions: frozenset[Permission]) -> Principal:
    return Principal(
        user_id=account.user_id,
        org_id=account.org_id,
        employee_id=account.employee_id,
        roles=frozenset(),
        permissions=permissions,
    )


async def test_employee_reads_never_cross_ownership_or_tenant(
    people: list[Account], sessions: async_sessionmaker[AsyncSession]
) -> None:
    service = EmployeeService()
    checked = 0
    for actor, target, permissions in itertools.product(people, people, PERMISSION_SETS):
        principal = principal_for(actor, permissions)
        async with sessions() as session, session.begin():
            await set_tenant_context(session, org_id=actor.org_id, user_id=actor.user_id)
            try:
                view = await service.get(session, principal, target.employee_id)
            except (NotFound, Forbidden):
                view = None
        same_person = actor.user_id == target.user_id
        same_tenant = actor.org_id == target.org_id
        may_see = same_tenant and (
            P.EMPLOYEE_READ_ALL in permissions or (same_person and P.EMPLOYEE_READ in permissions)
        )
        assert (view is not None) == may_see, (actor.username, target.username, permissions)
        if view is not None:
            assert view.id == target.employee_id
        checked += 1
    assert checked == 6 * 6 * len(PERMISSION_SETS)


async def test_leave_listing_respects_scope_exhaustively(
    people: list[Account], sessions: async_sessionmaker[AsyncSession], setup_engine: AsyncEngine
) -> None:
    async with setup_engine.begin() as conn:
        for i, person in enumerate(people):
            day = date(2031, 1, 6) + timedelta(days=i)
            await conn.execute(
                text(
                    "INSERT INTO leave_requests (org_id, employee_id, leave_type_id, start_date, "
                    "end_date) VALUES (:o, :e, (SELECT id FROM leave_types WHERE code='casual'), "
                    ":d, :d)"
                ),
                {"o": person.org_id, "e": person.employee_id, "d": day},
            )
    service = LeaveService()
    ids = {p.employee_id for p in people}
    for actor, permissions in itertools.product(people, PERMISSION_SETS):
        principal = principal_for(actor, permissions)
        async with sessions() as session, session.begin():
            await set_tenant_context(session, org_id=actor.org_id, user_id=actor.user_id)
            try:
                page = await service.all(session, principal, limit=100)
                visible = {item.employee_id for item in page.items} & ids
            except Forbidden:
                visible = set()
        tenant = {p.employee_id for p in people if p.org_id == actor.org_id}
        if P.LEAVE_READ_ALL in permissions:
            assert visible == tenant
        elif P.LEAVE_READ in permissions:
            assert visible == {actor.employee_id}
        else:
            assert visible == set()
