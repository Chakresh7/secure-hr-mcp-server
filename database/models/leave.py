from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    SmallInteger,
    Text,
    text,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, pg_enum
from database.models.enums import LeaveStatus


class LeaveType(Base):
    """Global reference data (seeded by migration)."""

    __tablename__ = "leave_types"

    id: Mapped[int] = mapped_column(SmallInteger, Identity(), primary_key=True)
    code: Mapped[str] = mapped_column(Text, unique=True)
    name: Mapped[str] = mapped_column(Text)
    annual_quota_days: Mapped[int]
    is_paid: Mapped[bool] = mapped_column(server_default=true())

    __table_args__ = (
        CheckConstraint("annual_quota_days >= 0", name="quota_non_negative"),
        CheckConstraint("code ~ '^[a-z_]{2,32}$'", name="code_format"),
    )


class LeaveRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant table (RLS by org_id)."""

    __tablename__ = "leave_requests"

    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"))
    employee_id: Mapped[uuid.UUID]
    leave_type_id: Mapped[int] = mapped_column(
        SmallInteger, ForeignKey("leave_types.id", ondelete="RESTRICT")
    )
    start_date: Mapped[date]
    end_date: Mapped[date]
    reason: Mapped[str | None] = mapped_column(Text)
    status: Mapped[LeaveStatus] = mapped_column(
        pg_enum(LeaveStatus, "leave_status"), server_default=LeaveStatus.PENDING.value
    )
    decided_by: Mapped[uuid.UUID | None]
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        ForeignKeyConstraint(
            ["org_id", "employee_id"],
            ["employees.org_id", "employees.id"],
            ondelete="CASCADE",
        ),
        # The decider must belong to the same tenant.
        ForeignKeyConstraint(
            ["org_id", "decided_by"], ["users.org_id", "users.id"], ondelete="RESTRICT"
        ),
        CheckConstraint("end_date >= start_date", name="end_after_start"),
        CheckConstraint("reason IS NULL OR length(reason) <= 1000", name="reason_length"),
        CheckConstraint(
            "decision_note IS NULL OR length(decision_note) <= 1000", name="decision_note_length"
        ),
        # Decided requests record who/when; undecided ones must not.
        CheckConstraint(
            "(status IN ('approved', 'rejected')) = "
            "(decided_by IS NOT NULL AND decided_at IS NOT NULL)",
            name="decision_consistency",
        ),
        Index(
            "ix_leave_requests_pending",
            "org_id",
            "status",
            postgresql_where=text("status = 'pending'"),
        ),
        Index("ix_leave_requests_org_employee_start", "org_id", "employee_id", "start_date"),
    )
