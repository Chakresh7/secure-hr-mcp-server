from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, Identity, Index, Text, func, text
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, pg_enum
from database.models.enums import AuditOutcome


class AuditLog(Base):
    """Append-only audit trail (runtime role has INSERT/SELECT only).

    No foreign keys on purpose: audit rows must outlive deleted users or orgs.
    ``org_id`` is NULL for pre-authentication events (unknown user, bad token).
    """

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    org_id: Mapped[uuid.UUID | None]
    user_id: Mapped[uuid.UUID | None]
    client_id: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    resource_type: Mapped[str | None] = mapped_column(Text)
    resource_id: Mapped[str | None] = mapped_column(Text)
    outcome: Mapped[AuditOutcome] = mapped_column(pg_enum(AuditOutcome, "audit_outcome"))
    reason: Mapped[str | None] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(server_default=func.now())
    # "metadata" is reserved on declarative classes, hence the attribute name.
    metadata_: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, server_default=text("'{}'::jsonb")
    )
    request_id: Mapped[str | None] = mapped_column(Text)
    client_ip: Mapped[str | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        CheckConstraint("length(action) BETWEEN 1 AND 128", name="action_length"),
        CheckConstraint("user_agent IS NULL OR length(user_agent) <= 512", name="ua_length"),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata_is_object"),
        Index("ix_audit_logs_timestamp_brin", "timestamp", postgresql_using="brin"),
        Index("ix_audit_logs_org_user_ts", "org_id", "user_id", "timestamp"),
        Index("ix_audit_logs_org_action_ts", "org_id", "action", "timestamp"),
        # No implicit RETURNING on insert: RETURNING makes PostgreSQL apply the
        # SELECT policy (org_id = tenant) to the new row, which pre-auth rows
        # (org_id NULL) can never pass. Writers never need the generated id.
        {"implicit_returning": False},
    )
