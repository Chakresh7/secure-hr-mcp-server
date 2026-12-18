from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Text, UniqueConstraint, text, true
from sqlalchemy.dialects.postgresql import CITEXT
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Login identity. Tenant table (RLS by org_id).

    ``username`` and ``email`` are globally unique (ADR-11), so login needs no org
    selector. ``username`` cannot contain '@', so a login string matches at most one
    row (by username *or* by email).
    """

    __tablename__ = "users"

    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), index=True
    )
    username: Mapped[str] = mapped_column(CITEXT, unique=True)
    email: Mapped[str] = mapped_column(CITEXT, unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(server_default=true())
    #: Bumped on logout-all, password change, disable and role changes (R-01).
    token_version: Mapped[int] = mapped_column(server_default=text("0"))
    last_login_at: Mapped[datetime | None]

    __table_args__ = (
        # Target of composite tenant FKs (org_id, user_id).
        UniqueConstraint("org_id", "id"),
        CheckConstraint("username ~ '^[a-z0-9][a-z0-9._-]{2,63}$'", name="username_format"),
        CheckConstraint(
            "email ~ '^[^@[:space:]]+@[^@[:space:]]+$' AND length(email) <= 254",
            name="email_format",
        ),
        CheckConstraint("token_version >= 0", name="token_version_non_negative"),
        CheckConstraint("length(password_hash) BETWEEN 20 AND 512", name="password_hash_length"),
    )
