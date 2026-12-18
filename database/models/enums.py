"""Enumerations stored as native PostgreSQL enum types."""

from enum import StrEnum


class EmploymentStatus(StrEnum):
    ACTIVE = "active"
    PROBATION = "probation"
    INACTIVE = "inactive"


class AttendanceStatus(StrEnum):
    PRESENT = "present"
    REMOTE = "remote"
    HALF_DAY = "half_day"
    ABSENT = "absent"
    ON_LEAVE = "on_leave"
    HOLIDAY = "holiday"


class LeaveStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


class AuditOutcome(StrEnum):
    ALLOWED = "allowed"
    DENIED = "denied"
    ERROR = "error"
    #: Intent row written before a mutation executes (Phase 9, migration 0009).
    ATTEMPTED = "attempted"
