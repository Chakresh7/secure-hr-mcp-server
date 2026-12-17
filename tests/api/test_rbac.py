"""RBAC administration, dynamic permission resolution, escalation and lock-out guards."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from database.migration_helpers import bump_token_version_for_role_sql
from domain.policies.permissions import ROLE_MATRIX, RoleName
from tests.support.accounts import Account, Org, create_org
from tests.support.app_fixtures import AccountFactory, bearer, login

pytestmark = [pytest.mark.integration, pytest.mark.security]

ADMIN = "/api/v1/admin"
ME = "/api/v1/auth/me"


async def _token(client: httpx.AsyncClient, account: Account) -> str:
    return str((await login(client, account))["access_token"])


def _role_url(account: Account, role: str) -> str:
    return f"{ADMIN}/users/{account.user_id}/roles/{role}"


# --- dynamic resolution from the database -----------------------------------------


@pytest.mark.parametrize(
    "roles",
    [("employee",), ("hr",), ("admin",), ("employee", "hr"), ("employee", "admin"), ()],
)
async def test_effective_permissions_are_the_union_of_db_roles(
    client: httpx.AsyncClient, make_account: AccountFactory, roles: tuple[str, ...]
) -> None:
    account = await make_account(roles=roles)
    me = (await client.get(ME, headers=bearer(await _token(client, account)))).json()
    expected = set().union(*(ROLE_MATRIX[RoleName(r)] for r in roles)) if roles else set()
    assert set(me["permissions"]) == {p.value for p in expected}
    assert me["roles"] == sorted(roles)


async def test_user_without_roles_is_denied_everywhere(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    headers = bearer(await _token(client, await make_account(roles=())))
    for path in (f"{ADMIN}/users", f"{ADMIN}/roles", f"{ADMIN}/permissions"):
        assert (await client.get(path, headers=headers)).status_code == 403, path


# --- read endpoints -----------------------------------------------------------------


@pytest.mark.parametrize("roles", [("employee",), ("employee", "hr")])
async def test_non_admins_cannot_read_rbac_catalogue(
    client: httpx.AsyncClient, make_account: AccountFactory, roles: tuple[str, ...]
) -> None:
    headers = bearer(await _token(client, await make_account(roles=roles)))
    assert (await client.get(f"{ADMIN}/roles", headers=headers)).status_code == 403
    assert (await client.get(f"{ADMIN}/permissions", headers=headers)).status_code == 403


async def test_admin_reads_roles_and_permissions(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    headers = bearer(await _token(client, await make_account(roles=("employee", "admin"))))
    roles = (await client.get(f"{ADMIN}/roles", headers=headers)).json()
    assert {r["name"]: set(r["permissions"]) for r in roles} == {
        role.value: {p.value for p in perms} for role, perms in ROLE_MATRIX.items()
    }
    permissions = (await client.get(f"{ADMIN}/permissions", headers=headers)).json()
    assert len(permissions) == 17


async def test_user_permissions_self_always_others_need_rbac_read(
    client: httpx.AsyncClient, make_account: AccountFactory, org_b: Org
) -> None:
    employee, colleague = await make_account(), await make_account()
    employee_headers = bearer(await _token(client, employee))
    own = await client.get(
        f"{ADMIN}/users/{employee.user_id}/permissions", headers=employee_headers
    )
    assert own.status_code == 200
    assert "leave:create" in own.json()["permissions"]
    other = await client.get(
        f"{ADMIN}/users/{colleague.user_id}/permissions", headers=employee_headers
    )
    assert other.status_code == 403

    admin_headers = bearer(await _token(client, await make_account(roles=("employee", "admin"))))
    seen = await client.get(f"{ADMIN}/users/{colleague.user_id}/permissions", headers=admin_headers)
    assert seen.status_code == 200
    outsider = await make_account(org=org_b)
    cross = await client.get(f"{ADMIN}/users/{outsider.user_id}/permissions", headers=admin_headers)
    assert cross.status_code == 404


# --- assignment, revocation and R-01 ----------------------------------------------------


async def test_assign_role_takes_effect_and_invalidates_existing_tokens(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    admin_headers = bearer(await _token(client, await make_account(roles=("employee", "admin"))))
    target = await make_account()
    old = await login(client, target)

    granted = await client.put(_role_url(target, "hr"), headers=admin_headers)
    assert granted.status_code == 200
    assert granted.json()["roles"] == ["employee", "hr"]
    assert "leave:approve" in granted.json()["permissions"]

    # R-01: the token issued before the change no longer works ...
    assert (await client.get(ME, headers=bearer(old["access_token"]))).status_code == 401
    # ... but the session survives: refreshing yields a token with the new permissions.
    refreshed = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": old["refresh_token"]}
    )
    assert refreshed.status_code == 200
    me = (await client.get(ME, headers=bearer(refreshed.json()["access_token"]))).json()
    assert "leave:approve" in me["permissions"]

    again = await client.put(_role_url(target, "hr"), headers=admin_headers)  # idempotent
    assert again.status_code == 200


async def test_revoking_hr_removes_access_immediately(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    admin_headers = bearer(await _token(client, await make_account(roles=("employee", "admin"))))
    hr = await make_account(roles=("employee", "hr"))
    hr_tokens = await login(client, hr)

    revoked = await client.delete(_role_url(hr, "hr"), headers=admin_headers)
    assert revoked.status_code == 200
    assert revoked.json()["roles"] == ["employee"]
    assert (await client.get(ME, headers=bearer(hr_tokens["access_token"]))).status_code == 401
    fresh = (await client.get(ME, headers=bearer(await _token(client, hr)))).json()
    assert "employee:read_all" not in fresh["permissions"]


async def test_unknown_role_is_rejected(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    admin_headers = bearer(await _token(client, await make_account(roles=("employee", "admin"))))
    target = await make_account()
    response = await client.put(_role_url(target, "superadmin"), headers=admin_headers)
    assert response.status_code == 422


# --- privilege escalation and cross-tenant attempts -------------------------------------


@pytest.mark.parametrize("roles", [("employee",), ("employee", "hr")])
@pytest.mark.parametrize("role", ["hr", "admin"])
async def test_non_admins_cannot_grant_roles_even_to_themselves(
    client: httpx.AsyncClient,
    make_account: AccountFactory,
    owner_engine: AsyncEngine,
    roles: tuple[str, ...],
    role: str,
) -> None:
    attacker = await make_account(roles=roles)
    headers = bearer(await _token(client, attacker))
    response = await client.put(_role_url(attacker, role), headers=headers)
    assert response.status_code == 403
    async with owner_engine.connect() as conn:
        held = set(
            (
                await conn.execute(
                    text(
                        "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
                        "WHERE ur.user_id = :u"
                    ),
                    {"u": attacker.user_id},
                )
            ).scalars()
        )
    assert held == set(roles)


async def test_admin_cannot_grant_roles_across_tenants(
    client: httpx.AsyncClient,
    make_account: AccountFactory,
    org_b: Org,
    owner_engine: AsyncEngine,
) -> None:
    admin_headers = bearer(await _token(client, await make_account(roles=("employee", "admin"))))
    outsider = await make_account(org=org_b)
    for method in ("PUT", "DELETE"):
        response = await client.request(method, _role_url(outsider, "admin"), headers=admin_headers)
        assert response.status_code == 404
    async with owner_engine.connect() as conn:
        count = (
            await conn.execute(
                text("SELECT count(*) FROM user_roles WHERE user_id = :u"),
                {"u": outsider.user_id},
            )
        ).scalar_one()
    assert count == 1  # still only `employee`


# --- lock-out guards ------------------------------------------------------------------


async def test_admin_cannot_remove_own_admin_role(
    client: httpx.AsyncClient, make_account: AccountFactory
) -> None:
    admin = await make_account(roles=("employee", "admin"))
    response = await client.delete(
        _role_url(admin, "admin"), headers=bearer(await _token(client, admin))
    )
    assert response.status_code == 409


async def _fresh_org_with_admins(
    owner_engine: AsyncEngine, make_account: AccountFactory, count: int
) -> list[Account]:
    org = await create_org(owner_engine)
    return [await make_account(org=org, roles=("employee", "admin")) for _ in range(count)]


@pytest.mark.parametrize("attempt", range(5))  # races are probabilistic
async def test_concurrent_mutual_demotion_keeps_one_admin(
    client: httpx.AsyncClient,
    make_account: AccountFactory,
    owner_engine: AsyncEngine,
    attempt: int,
) -> None:
    a, b = await _fresh_org_with_admins(owner_engine, make_account, 2)
    headers_a = bearer(await _token(client, a))
    headers_b = bearer(await _token(client, b))
    results = await asyncio.gather(
        client.delete(_role_url(b, "admin"), headers=headers_a),
        client.delete(_role_url(a, "admin"), headers=headers_b),
    )
    statuses = sorted(r.status_code for r in results)
    # One demotion wins. The loser is either blocked by the last-admin guard (409)
    # or finds its own token invalidated by the winner's version bump (401).
    assert statuses[0] == 200 and statuses[1] in (401, 409)
    async with owner_engine.connect() as conn:
        admins = (
            await conn.execute(
                text(
                    "SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
                    "WHERE r.name = 'admin' AND ur.user_id IN (:a, :b)"
                ),
                {"a": a.user_id, "b": b.user_id},
            )
        ).scalar_one()
    assert admins == 1


@pytest.mark.parametrize("attempt", range(5))  # races are probabilistic
async def test_concurrent_mutual_disable_keeps_one_active_admin(
    client: httpx.AsyncClient,
    make_account: AccountFactory,
    owner_engine: AsyncEngine,
    attempt: int,
) -> None:
    a, b = await _fresh_org_with_admins(owner_engine, make_account, 2)
    headers_a = bearer(await _token(client, a))
    headers_b = bearer(await _token(client, b))
    await asyncio.gather(
        client.post(f"{ADMIN}/users/{b.user_id}/disable", headers=headers_a),
        client.post(f"{ADMIN}/users/{a.user_id}/disable", headers=headers_b),
    )
    async with owner_engine.connect() as conn:
        active = (
            await conn.execute(
                text("SELECT count(*) FROM users WHERE id IN (:a, :b) AND is_active"),
                {"a": a.user_id, "b": b.user_id},
            )
        ).scalar_one()
    assert active == 1


# --- R-01: role->permission mapping changes via migration helper -------------------------


async def test_role_permission_mapping_change_invalidates_holders_only(
    client: httpx.AsyncClient, make_account: AccountFactory, owner_engine: AsyncEngine
) -> None:
    hr = await make_account(roles=("employee", "hr"))
    employee = await make_account()
    hr_token, employee_token = await _token(client, hr), await _token(client, employee)

    async with owner_engine.begin() as conn:
        await conn.execute(text(bump_token_version_for_role_sql("hr")))

    assert (await client.get(ME, headers=bearer(hr_token))).status_code == 401
    assert (await client.get(ME, headers=bearer(employee_token))).status_code == 200


def test_migration_helper_rejects_unsafe_role_names() -> None:
    with pytest.raises(ValueError):
        bump_token_version_for_role_sql("hr'; DROP TABLE users; --")
