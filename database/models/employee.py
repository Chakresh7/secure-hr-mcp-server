from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, pg_enum
from database.models.enums import EmploymentStatus


class Employee(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tenant table (RLS by org_id).

    All links (user, department, manager) are *composite* FKs that include org_id,
    so an employee can never reference another tenant's rows, even through a bug.
    """

    __tablename__ = "employees"

    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"))
    user_id: Mapped[uuid.UUID | None] = mapped_column(unique=True)
    employee_code: Mapped[str] = mapped_column(Text)
    full_name: Mapped[str] = mapped_column(Text)
    department_id: Mapped[uuid.UUID]
    designation: Mapped[str] = mapped_column(Text)
    manager_id: Mapped[uuid.UUID | None]
    joining_date: Mapped[date]
    employment_status: Mapped[EmploymentStatus] = mapped_column(
        pg_enum(EmploymentStatus, "employment_status"),
        server_default=EmploymentStatus.ACTIVE.value,
    )

    __table_args__ = (
        UniqueConstraint("org_id", "employee_code"),
        # Target of composite tenant FKs (org_id, employee_id / manager_id).
        UniqueConstraint("org_id", "id"),
        ForeignKeyConstraint(
            ["org_id", "user_id"], ["users.org_id", "users.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["org_id", "department_id"],
            ["departments.org_id", "departments.id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["org_id", "manager_id"], ["employees.org_id", "employees.id"], ondelete="RESTRICT"
        ),
        CheckConstraint("manager_id IS NULL OR manager_id <> id", name="not_own_manager"),
        CheckConstraint("employee_code ~ '^[A-Z0-9-]{3,32}$'", name="employee_code_format"),
        CheckConstraint("length(full_name) BETWEEN 1 AND 200", name="full_name_length"),
        CheckConstraint("length(designation) BETWEEN 1 AND 120", name="designation_length"),
        Index("ix_employees_org_department", "org_id", "department_id"),
        Index("ix_employees_org_manager", "org_id", "manager_id"),
        Index("ix_employees_org_status", "org_id", "employment_status"),
    )
