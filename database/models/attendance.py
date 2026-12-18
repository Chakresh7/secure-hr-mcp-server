from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin, pg_enum
from database.models.enums import AttendanceStatus


class AttendanceRecord(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Tenant table (RLS by org_id). Read-only through the API/MCP in v1."""

    __tablename__ = "attendance_records"

    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"))
    employee_id: Mapped[uuid.UUID]
    work_date: Mapped[date]
    check_in: Mapped[datetime | None]
    check_out: Mapped[datetime | None]
    status: Mapped[AttendanceStatus] = mapped_column(pg_enum(AttendanceStatus, "attendance_status"))

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "employee_id"],
            ["employees.org_id", "employees.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("employee_id", "work_date"),
        CheckConstraint(
            "check_out IS NULL OR (check_in IS NOT NULL AND check_out > check_in)",
            name="check_out_after_check_in",
        ),
        Index("ix_attendance_records_org_work_date", "org_id", "work_date"),
    )
