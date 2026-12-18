from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy import CheckConstraint, ForeignKey, Index, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin


class OrgPolicy(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Versioned, per-organization policy documents (leave, attendance).

    Tenant table (FORCE RLS). Read-only for the runtime role in v1; published by
    seed/admin tooling. The body is organization-authored markdown: served to LLMs
    as DATA, never as instructions.
    """

    __tablename__ = "org_policies"

    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="RESTRICT"))
    kind: Mapped[str] = mapped_column(Text)
    version: Mapped[int]
    effective_from: Mapped[date]
    body_md: Mapped[str] = mapped_column(Text)

    __table_args__ = (
        UniqueConstraint("org_id", "kind", "version"),
        CheckConstraint("kind IN ('leave', 'attendance')", name="kind_known"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("length(body_md) BETWEEN 1 AND 20000", name="body_length"),
        Index("ix_org_policies_current", "org_id", "kind", "effective_from"),
    )
