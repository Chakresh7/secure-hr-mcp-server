"""Import every model so ``Base.metadata`` is complete (Alembic, tests)."""

from database.models.attendance import AttendanceRecord
from database.models.audit import AuditLog
from database.models.department import Department
from database.models.employee import Employee
from database.models.enums import AttendanceStatus, AuditOutcome, EmploymentStatus, LeaveStatus
from database.models.leave import LeaveRequest, LeaveType
from database.models.org_policy import OrgPolicy
from database.models.organization import Organization
from database.models.rbac import Permission, Role, RolePermission, UserRole
from database.models.token import OAuthAuthorizationCode, OAuthClient, RefreshToken
from database.models.user import User

__all__ = [
    "AttendanceRecord",
    "AttendanceStatus",
    "AuditLog",
    "AuditOutcome",
    "Department",
    "Employee",
    "EmploymentStatus",
    "LeaveRequest",
    "LeaveStatus",
    "LeaveType",
    "OAuthAuthorizationCode",
    "OAuthClient",
    "OrgPolicy",
    "Organization",
    "Permission",
    "RefreshToken",
    "Role",
    "RolePermission",
    "User",
    "UserRole",
]

#: Tables isolated per tenant by RLS (Phase 7). audit_logs has its own policy shape.
TENANT_TABLES: tuple[str, ...] = (
    "users",
    "departments",
    "employees",
    "attendance_records",
    "leave_requests",
    "org_policies",
)
