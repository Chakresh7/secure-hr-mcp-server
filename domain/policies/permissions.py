"""Permission catalogue and role matrix: the single source of truth in code.

Code decides *which* permissions exist; the database decides *who* holds them.
Migration 0003 seeds a frozen copy of this data, and a test asserts the database
matches these constants exactly. Created in Phase 2 (data only); the policy engine
is added in Phase 4.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType


class Permission(StrEnum):
    EMPLOYEE_READ = "employee:read"
    EMPLOYEE_READ_ALL = "employee:read_all"
    EMPLOYEE_CREATE = "employee:create"
    EMPLOYEE_UPDATE = "employee:update"
    EMPLOYEE_DELETE = "employee:delete"
    ATTENDANCE_READ = "attendance:read"
    ATTENDANCE_READ_ALL = "attendance:read_all"
    LEAVE_READ = "leave:read"
    LEAVE_CREATE = "leave:create"
    LEAVE_READ_ALL = "leave:read_all"
    LEAVE_APPROVE = "leave:approve"
    DEPARTMENT_READ = "department:read"
    DEPARTMENT_MANAGE = "department:manage"
    AUDIT_READ = "audit:read"
    RBAC_READ = "rbac:read"
    USER_MANAGE = "user:manage"
    ROLE_MANAGE = "role:manage"


class RoleName(StrEnum):
    EMPLOYEE = "employee"
    HR = "hr"
    ADMIN = "admin"


P = Permission

ROLE_MATRIX: Mapping[RoleName, frozenset[Permission]] = MappingProxyType(
    {
        RoleName.EMPLOYEE: frozenset(
            {P.EMPLOYEE_READ, P.ATTENDANCE_READ, P.LEAVE_READ, P.LEAVE_CREATE}
        ),
        RoleName.HR: frozenset(
            {
                P.EMPLOYEE_READ,
                P.EMPLOYEE_READ_ALL,
                P.EMPLOYEE_CREATE,
                P.EMPLOYEE_UPDATE,
                P.ATTENDANCE_READ_ALL,
                P.LEAVE_READ_ALL,
                P.LEAVE_APPROVE,
                P.DEPARTMENT_READ,
            }
        ),
        # Explicit full list, never a wildcard: future sensitive permissions must
        # be granted deliberately.
        RoleName.ADMIN: frozenset(
            {
                P.EMPLOYEE_READ,
                P.EMPLOYEE_READ_ALL,
                P.EMPLOYEE_CREATE,
                P.EMPLOYEE_UPDATE,
                P.EMPLOYEE_DELETE,
                P.ATTENDANCE_READ,
                P.ATTENDANCE_READ_ALL,
                P.LEAVE_READ,
                P.LEAVE_CREATE,
                P.LEAVE_READ_ALL,
                P.LEAVE_APPROVE,
                P.DEPARTMENT_READ,
                P.DEPARTMENT_MANAGE,
                P.AUDIT_READ,
                P.RBAC_READ,
                P.USER_MANAGE,
                P.ROLE_MANAGE,
            }
        ),
    }
)
