"""Builds the process-wide policy engine with every rule registered."""

from __future__ import annotations

from domain.policies.engine import Action, PolicyEngine
from domain.policies.rules import records, users

_RULES = {
    Action.READ_EMPLOYEE: records.read_employee,
    Action.CREATE_EMPLOYEE: records.create_employee,
    Action.UPDATE_EMPLOYEE: records.update_employee,
    Action.DEACTIVATE_EMPLOYEE: records.deactivate_employee,
    Action.READ_ATTENDANCE: records.read_attendance,
    Action.READ_LEAVE: records.read_leave,
    Action.SUBMIT_LEAVE: records.submit_leave,
    Action.DECIDE_LEAVE: records.decide_leave,
    Action.READ_DEPARTMENT: records.read_department,
    Action.READ_ORG_POLICY: records.read_org_policy,
    Action.READ_AUDIT: records.read_audit,
    Action.READ_OWN_ACCOUNT: records.read_own_account,
    Action.MANAGE_USERS: records.manage_users,
    Action.MANAGE_ROLES: records.manage_roles,
    Action.READ_USER_PERMISSIONS: users.read_user_permissions,
}


def build_policy_engine() -> PolicyEngine:
    engine = PolicyEngine()
    for action, rule in _RULES.items():
        engine.register(action, rule)
    engine.assert_complete()
    return engine


#: The single engine used by FastAPI and FastMCP.
POLICY = build_policy_engine()
