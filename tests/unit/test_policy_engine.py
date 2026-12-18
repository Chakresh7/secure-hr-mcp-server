"""Policy engine: truth table, deny-by-default, rules, decision events, code hygiene."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest

from domain.errors import Forbidden
from domain.policies.engine import (
    Action,
    Decision,
    Grant,
    PolicyEngine,
    PolicyNotDefined,
    Scope,
    TargetRef,
)
from domain.policies.permissions import ROLE_MATRIX, Permission, RoleName
from domain.policies.registry import POLICY, build_policy_engine
from domain.principal import Principal

PROJECT = Path(__file__).resolve().parents[2]


def principal(*roles: RoleName, user_id: uuid.UUID | None = None) -> Principal:
    permissions = frozenset().union(*(ROLE_MATRIX[r] for r in roles)) if roles else frozenset()
    return Principal(
        user_id=user_id or uuid.uuid4(),
        org_id=uuid.uuid4(),
        employee_id=None,
        roles=frozenset(r.value for r in roles),
        permissions=permissions,
    )


@pytest.mark.parametrize("role", list(RoleName))
@pytest.mark.parametrize("permission", list(Permission))
def test_truth_table_matches_role_matrix(role: RoleName, permission: Permission) -> None:
    who = principal(role)
    if permission in ROLE_MATRIX[role]:
        POLICY.authorize(who, permission)
    else:
        with pytest.raises(Forbidden):
            POLICY.authorize(who, permission)


def test_no_roles_means_no_access() -> None:
    nobody = principal()
    for permission in Permission:
        with pytest.raises(Forbidden):
            POLICY.authorize(nobody, permission)


def test_all_listed_permissions_are_required() -> None:
    hr = principal(RoleName.EMPLOYEE, RoleName.HR)
    POLICY.authorize(hr, Permission.EMPLOYEE_READ_ALL, Permission.DEPARTMENT_READ)
    with pytest.raises(Forbidden) as info:
        POLICY.authorize(hr, Permission.EMPLOYEE_READ_ALL, Permission.AUDIT_READ)
    assert info.value.reason == "missing_permission:audit:read"


def test_authorize_requires_at_least_one_permission() -> None:
    with pytest.raises(ValueError):
        POLICY.authorize(principal(RoleName.ADMIN))


def test_unregistered_action_is_denied_not_allowed() -> None:
    engine = PolicyEngine()  # no rules
    with pytest.raises(PolicyNotDefined):
        engine.authorize_action(principal(RoleName.ADMIN), Action.READ_USER_PERMISSIONS)
    with pytest.raises(RuntimeError, match="no policy rule"):
        engine.assert_complete()


def test_registry_is_complete_and_rejects_duplicates() -> None:
    engine = build_policy_engine()
    engine.assert_complete()
    with pytest.raises(ValueError):
        engine.register(Action.READ_USER_PERMISSIONS, lambda p, t: Grant(Scope.ORG, "x"))


def test_read_user_permissions_rule() -> None:
    employee = principal(RoleName.EMPLOYEE)
    own = TargetRef(kind="user", id=employee.user_id)
    other = TargetRef(kind="user", id=uuid.uuid4())

    assert POLICY.authorize_action(employee, Action.READ_USER_PERMISSIONS, own).scope is Scope.SELF
    with pytest.raises(Forbidden):
        POLICY.authorize_action(employee, Action.READ_USER_PERMISSIONS, other)
    with pytest.raises(Forbidden):  # HR lacks rbac:read
        POLICY.authorize_action(
            principal(RoleName.EMPLOYEE, RoleName.HR), Action.READ_USER_PERMISSIONS, other
        )
    admin = principal(RoleName.EMPLOYEE, RoleName.ADMIN)
    assert POLICY.authorize_action(admin, Action.READ_USER_PERMISSIONS, other).scope is Scope.ORG


def test_rule_requires_a_target() -> None:
    with pytest.raises(ValueError):
        POLICY.authorize_action(principal(RoleName.ADMIN), Action.READ_USER_PERMISSIONS, None)


def test_every_decision_is_published_and_listener_errors_are_contained() -> None:
    seen: list[Decision] = []

    def broken(_: Decision) -> None:
        raise RuntimeError("listener bug")

    remove_broken = POLICY.subscribe(broken)
    remove_seen = POLICY.subscribe(seen.append)
    try:
        who = principal(RoleName.EMPLOYEE)
        POLICY.authorize(who, Permission.LEAVE_READ)
        with pytest.raises(Forbidden):  # a failing listener never turns deny into allow
            POLICY.authorize(who, Permission.AUDIT_READ)
    finally:
        remove_broken()
        remove_seen()
    assert [(d.subject, d.allowed) for d in seen] == [("leave:read", True), ("audit:read", False)]
    assert seen[1].reason == "missing_permission:audit:read"


_PERMISSION_LITERAL = re.compile(
    r"""["'](employee|attendance|leave|department|audit|rbac|user|role):[a-z_]+["']"""
)


def test_permission_strings_live_only_in_the_catalogue() -> None:
    """No hard-coded permission literals in application code (use the Permission enum)."""
    allowed = {PROJECT / "domain" / "policies" / "permissions.py"}
    offenders = []
    for package in ("app", "core", "database", "domain", "mcp_server", "mcp_client"):
        for path in (PROJECT / package).rglob("*.py"):
            if path in allowed:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if _PERMISSION_LITERAL.search(line):
                    offenders.append(f"{path.relative_to(PROJECT)}:{number}")
    assert offenders == []
