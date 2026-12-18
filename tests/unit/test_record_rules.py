"""Record-level rules: scope truth tables, owner constraints, repository contracts,
mock guard."""

from __future__ import annotations

import inspect
import types
import uuid
from unittest.mock import Mock

import pytest
from sqlalchemy import select

from database.models import AuditLog, Department, Employee, LeaveRequest
from domain.errors import Forbidden
from domain.policies.engine import Action, PolicyEngine, Scope, TargetRef
from domain.policies.permissions import Permission
from domain.policies.registry import POLICY
from domain.principal import Principal
from domain.repositories import employees, hr_records, rbac
from domain.repositories.scoping import apply_scope, require_org
from tests.support.guards import assert_real_authorization

P = Permission


def who(*permissions: Permission, employee: bool = True) -> Principal:
    return Principal(
        user_id=uuid.uuid4(),
        org_id=uuid.uuid4(),
        employee_id=uuid.uuid4() if employee else None,
        roles=frozenset(),
        permissions=frozenset(permissions),
    )


@pytest.mark.parametrize(
    ("action", "org_wide", "own"),
    [
        (Action.READ_EMPLOYEE, P.EMPLOYEE_READ_ALL, P.EMPLOYEE_READ),
        (Action.READ_ATTENDANCE, P.ATTENDANCE_READ_ALL, P.ATTENDANCE_READ),
        (Action.READ_LEAVE, P.LEAVE_READ_ALL, P.LEAVE_READ),
    ],
)
def test_read_rules_scope_truth_table(
    action: Action, org_wide: Permission, own: Permission
) -> None:
    assert POLICY.authorize_action(who(org_wide, own), action).scope is Scope.ORG
    assert POLICY.authorize_action(who(org_wide), action).scope is Scope.ORG
    assert POLICY.authorize_action(who(own), action).scope is Scope.SELF
    with pytest.raises(Forbidden):
        POLICY.authorize_action(who(), action)


def test_consent_limited_hr_principal_stays_self_scoped() -> None:
    """Effective permissions = DB AND token: an HR user whose client was granted only
    employee:read is SELF-scoped."""
    assert POLICY.authorize_action(who(P.EMPLOYEE_READ), Action.READ_EMPLOYEE).scope is Scope.SELF


@pytest.mark.parametrize(
    ("action", "permission", "reason"),
    [
        (Action.UPDATE_EMPLOYEE, P.EMPLOYEE_UPDATE, "self_edit"),
        (Action.DEACTIVATE_EMPLOYEE, P.EMPLOYEE_DELETE, "self_target"),
        (Action.DECIDE_LEAVE, P.LEAVE_APPROVE, "self_approval"),
    ],
)
def test_write_rules_owner_constraints(action: Action, permission: Permission, reason: str) -> None:
    actor = who(permission)
    # Pre-lookup (owner unknown): permission decides, ORG scope.
    assert (
        POLICY.authorize_action(actor, action, TargetRef(kind="x", id=uuid.uuid4())).scope
        is Scope.ORG
    )
    # Post-lookup, someone else's record: allowed.
    other = TargetRef(kind="x", id=uuid.uuid4(), owner_user_id=uuid.uuid4())
    assert POLICY.authorize_action(actor, action, other).scope is Scope.ORG
    # Post-lookup, own record: forbidden with a precise reason.
    own = TargetRef(kind="x", id=uuid.uuid4(), owner_user_id=actor.user_id)
    with pytest.raises(Forbidden) as info:
        POLICY.authorize_action(actor, action, own)
    assert info.value.reason == reason
    # Without the permission: forbidden regardless of owner.
    with pytest.raises(Forbidden):
        POLICY.authorize_action(who(), action, other)


def test_fixed_scope_rules() -> None:
    assert POLICY.authorize_action(who(P.LEAVE_CREATE), Action.SUBMIT_LEAVE).scope is Scope.SELF
    assert POLICY.authorize_action(who(), Action.READ_OWN_ACCOUNT).scope is Scope.SELF
    for action, permission in [
        (Action.CREATE_EMPLOYEE, P.EMPLOYEE_CREATE),
        (Action.READ_DEPARTMENT, P.DEPARTMENT_READ),
        (Action.READ_AUDIT, P.AUDIT_READ),
        (Action.MANAGE_USERS, P.USER_MANAGE),
        (Action.MANAGE_ROLES, P.ROLE_MANAGE),
    ]:
        assert POLICY.authorize_action(who(permission), action).scope is Scope.ORG
        with pytest.raises(Forbidden):
            POLICY.authorize_action(who(), action)


def test_every_action_has_a_rule() -> None:
    POLICY.assert_complete()


# --- apply_scope ---------------------------------------------------------------------------


def test_apply_scope_builds_tenant_and_owner_filters() -> None:
    actor = who()
    org_sql = str(apply_scope(select(Employee.id), Employee, actor, Scope.ORG))
    self_sql = str(apply_scope(select(Employee.id), Employee, actor, Scope.SELF))
    assert "employees.org_id" in org_sql and "user_id" not in org_sql.split("WHERE")[1]
    assert "employees.user_id" in self_sql.split("WHERE")[1]
    leave_sql = str(apply_scope(select(LeaveRequest.id), LeaveRequest, actor, Scope.SELF))
    assert "leave_requests.employee_id" in leave_sql.split("WHERE")[1]
    # No linked employee record: SELF scope owns nothing (false predicate).
    orphan = str(
        apply_scope(select(LeaveRequest.id), LeaveRequest, who(employee=False), Scope.SELF)
    )
    assert "false" in orphan.lower()
    for model in (Department, AuditLog):
        with pytest.raises(ValueError, match="no SELF scope"):
            apply_scope(select(model.id), model, actor, Scope.SELF)
    with pytest.raises(ValueError):
        require_org(Scope.SELF)


# --- repository contract: every tenant-table function REQUIRES a scope -----------------------

_EXEMPT = {
    # global reference data / identity bootstrap / role-table helpers (no tenant rows)
    "leave_type",
    "leave_types",
    "access_for_token_grant",
    "lock_admin_guard",
    "role_id",
    "add_role",
    "remove_role",
    "list_roles",
    "list_permissions",
}


@pytest.mark.parametrize("module", [employees, hr_records, rbac], ids=lambda m: m.__name__)
def test_repository_functions_require_keyword_only_scope(module: types.ModuleType) -> None:
    checked = 0
    for name, fn in vars(module).items():
        if not inspect.iscoroutinefunction(fn) or fn.__module__ != module.__name__:
            continue
        if name in _EXEMPT:
            continue
        param = inspect.signature(fn).parameters.get("scope")
        assert param is not None, f"{module.__name__}.{name} takes no scope"
        assert param.kind is inspect.Parameter.KEYWORD_ONLY, name
        assert param.default is inspect.Parameter.empty, f"{name}: scope must have no default"
        checked += 1
    assert checked >= 4


# --- mock guard ------------------------------------------------------------------------------


def test_mock_guard_detects_patched_engine(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_real_authorization()
    monkeypatch.setattr(POLICY, "authorize_action", Mock())
    with pytest.raises(AssertionError, match="patched"):
        assert_real_authorization()
    monkeypatch.undo()
    monkeypatch.setattr(employees, "get", Mock())
    with pytest.raises(AssertionError, match="mocked"):
        assert_real_authorization()
    monkeypatch.undo()
    assert type(POLICY) is PolicyEngine
