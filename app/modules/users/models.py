"""ORM models owned by the users module (app.users and app.user_preferences)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.constants import (
    DEFAULT_USER_LOCALE,
    DEFAULT_USER_TIMEZONE,
    MAX_DISPLAY_NAME_LENGTH,
    MAX_EMAIL_LENGTH,
)
from app.modules.users.constants import PlatformRole, UserStatus
from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class User(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Registered platform user account."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "email_normalized = lower(btrim(email_normalized)) "
            "AND char_length(email_normalized) > 0",
            name="email_normalized_format",
        ),
        CheckConstraint(
            "platform_role IN ('user', 'admin')",
            name="platform_role",
        ),
        CheckConstraint(
            "status IN ('active', 'suspended', 'deleted')",
            name="status",
        ),
        CheckConstraint(
            "(status = 'deleted' AND deleted_at IS NOT NULL) "
            "OR (status <> 'deleted' AND deleted_at IS NULL)",
            name="deleted_consistency",
        ),
        Index(
            "uq_users_email_normalized_active",
            "email_normalized",
            unique=True,
            postgresql_where=text("deleted_at IS NULL AND status <> 'deleted'"),
        ),
    )

    email: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), nullable=False)
    email_normalized: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH), nullable=False)
    display_name: Mapped[str] = mapped_column(String(MAX_DISPLAY_NAME_LENGTH), nullable=False)
    given_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    family_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    locale: Mapped[str] = mapped_column(
        String(35),
        nullable=False,
        default=DEFAULT_USER_LOCALE,
        server_default=text(f"'{DEFAULT_USER_LOCALE}'"),
    )
    timezone: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default=DEFAULT_USER_TIMEZONE,
        server_default=text(f"'{DEFAULT_USER_TIMEZONE}'"),
    )
    platform_role: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default=PlatformRole.USER.value,
        server_default=text("'user'"),
    )
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default=UserStatus.ACTIVE.value,
        server_default=text("'active'"),
    )
    email_verified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UserPreference(Base, TimestampMixin):
    """Per-user extensible preferences stored as validated JSON object."""

    __tablename__ = "user_preferences"
    __table_args__ = (
        CheckConstraint(
            "jsonb_typeof(preferences) = 'object'",
            name="preferences_object",
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    preferences: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
