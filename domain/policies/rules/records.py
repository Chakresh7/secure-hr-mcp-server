"""Record-level rules (Phase 7): every decision returns the SCOPE a query may use.

* Read rules widen to ORG only with the org-wide permission, fall back to SELF
  with the self permission, and deny otherwise. They use EFFECTIVE permissions
  (DB AND token scopes), so a client consented only `employee:read` stays at SELF
  even when the user is HR.
* Write rules are evaluated twice by services: before the lookup (no owner known:
  permission check, ORG scope) and after the target row is locked within that
  scope (owner known: self-targeting constraints). Both decisions are published.
"""

from __future__ import annotations

from domain.errors import Forbidden
from domain.policies.engine import Grant, Scope, TargetRef
from domain.policies.permissions import Permission
from domain.principal import Principal

P = Permission


def _require(principal: Principal, permission: Permission) -> None:
    if not principal.has(permission):
        raise Forbidden(reason=f"missing_permission:{permission.value}")


def _org_or_self(
    principal: Principal, org_wide: Permission, own: Permission | None = None
) -> Grant:
    if principal.has(org_wide):
        return Grant(Scope.ORG, org_wide.value)
    if own is not None and principal.has(own):
        return Grant(Scope.SELF, own.value)
    raise Forbidden(reason=f"missing_permission:{(own or org_wide).value}")


def _targets_self(principal: Principal, target: TargetRef | None) -> bool:
    return target is not None and target.owner_user_id == principal.user_id


# --- reads -------------------------------------------------------------------------------


def read_employee(principal: Principal, target: TargetRef | None) -> Grant:
    return _org_or_self(principal, P.EMPLOYEE_READ_ALL, P.EMPLOYEE_READ)


def read_attendance(principal: Principal, target: TargetRef | None) -> Grant:
    return _org_or_self(principal, P.ATTENDANCE_READ_ALL, P.ATTENDANCE_READ)


def read_leave(principal: Principal, target: TargetRef | None) -> Grant:
    return _org_or_self(principal, P.LEAVE_READ_ALL, P.LEAVE_READ)


def read_department(principal: Principal, target: TargetRef | None) -> Grant:
    return _org_or_self(principal, P.DEPARTMENT_READ)


def read_audit(principal: Principal, target: TargetRef | None) -> Grant:
    return _org_or_self(principal, P.AUDIT_READ)


def read_org_policy(principal: Principal, target: TargetRef | None) -> Grant:
    """Published policy documents are readable by every member of the organization."""
    return Grant(Scope.ORG, "org_member")


def read_own_account(principal: Principal, target: TargetRef | None) -> Grant:
    """Every authenticated principal may read its own account, nothing else."""
    return Grant(Scope.SELF, "own_account")


# --- writes ----------------------------------------------------------------------------------


def create_employee(principal: Principal, target: TargetRef | None) -> Grant:
    _require(principal, P.EMPLOYEE_CREATE)
    return Grant(Scope.ORG, P.EMPLOYEE_CREATE.value)


def update_employee(principal: Principal, target: TargetRef | None) -> Grant:
    _require(principal, P.EMPLOYEE_UPDATE)
    if _targets_self(principal, target):
        # Stricter than the plan's "unless admin": nobody edits their own HR record
        # (designation, department, manager) through HR tooling.
        raise Forbidden("You cannot edit your own employee record.", reason="self_edit")
    return Grant(Scope.ORG, P.EMPLOYEE_UPDATE.value)


def deactivate_employee(principal: Principal, target: TargetRef | None) -> Grant:
    _require(principal, P.EMPLOYEE_DELETE)
    if _targets_self(principal, target):
        raise Forbidden("You cannot deactivate your own employee record.", reason="self_target")
    return Grant(Scope.ORG, P.EMPLOYEE_DELETE.value)


def submit_leave(principal: Principal, target: TargetRef | None) -> Grant:
    """Leave is always submitted for the caller: the scope is SELF by definition."""
    _require(principal, P.LEAVE_CREATE)
    return Grant(Scope.SELF, P.LEAVE_CREATE.value)


def decide_leave(principal: Principal, target: TargetRef | None) -> Grant:
    _require(principal, P.LEAVE_APPROVE)
    if _targets_self(principal, target):
        raise Forbidden("You cannot decide your own leave request.", reason="self_approval")
    return Grant(Scope.ORG, P.LEAVE_APPROVE.value)


def manage_users(principal: Principal, target: TargetRef | None) -> Grant:
    _require(principal, P.USER_MANAGE)
    return Grant(Scope.ORG, P.USER_MANAGE.value)


def manage_roles(principal: Principal, target: TargetRef | None) -> Grant:
    _require(principal, P.ROLE_MANAGE)
    return Grant(Scope.ORG, P.ROLE_MANAGE.value)
