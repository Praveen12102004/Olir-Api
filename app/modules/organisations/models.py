"""ORM models owned by the organisations module (organisations & memberships)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.modules.organisations.constants import MembershipStatus, OrganisationStatus
from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Organisation(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Multi-tenant workspace (personal or business)."""

    __tablename__ = "organisations"
    __table_args__ = (
        CheckConstraint(
            "organisation_type IN ('personal', 'business')",
            name="type",
        ),
        CheckConstraint(
            "status IN ('active', 'suspended', 'deleted')",
            name="status",
        ),
        CheckConstraint(
            "slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$' AND char_length(slug) >= 3",
            name="slug_format",
        ),
        CheckConstraint(
            "(status = 'deleted' AND deleted_at IS NOT NULL) "
            "OR (status <> 'deleted' AND deleted_at IS NULL)",
            name="deleted_consistency",
        ),
        CheckConstraint(
            "jsonb_typeof(settings) = 'object'",
            name="settings_object",
        ),
        Index(
            "uq_organisations_slug_active",
            "slug",
            unique=True,
            postgresql_where=text("deleted_at IS NULL AND status <> 'deleted'"),
        ),
        Index(
            "uq_organisations_one_personal_per_user",
            "created_by",
            unique=True,
            postgresql_where=text(
                "organisation_type = 'personal' AND deleted_at IS NULL AND status <> 'deleted'"
            ),
        ),
        Index("ix_organisations_created_by", "created_by"),
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False)
    organisation_type: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default=OrganisationStatus.ACTIVE.value,
        server_default=text("'active'"),
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    members: Mapped[list["OrganisationMember"]] = relationship(
        back_populates="organisation",
        passive_deletes=True,
    )


class OrganisationMember(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """User membership and role within an organisation."""

    __tablename__ = "organisation_members"
    __table_args__ = (
        UniqueConstraint(
            "organisation_id",
            "user_id",
            name="uq_organisation_members_org_user",
        ),
        CheckConstraint(
            "role IN ('owner', 'admin', 'member', 'viewer')",
            name="role",
        ),
        CheckConstraint(
            "membership_status IN ('invited', 'active', 'suspended', 'removed')",
            name="status",
        ),
        CheckConstraint(
            "(membership_status = 'active' AND joined_at IS NOT NULL) "
            "OR (membership_status <> 'active')",
            name="joined_when_active",
        ),
        Index("ix_organisation_members_user_status", "user_id", "membership_status"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="CASCADE"),
        nullable=False,
    )
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    membership_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default=MembershipStatus.ACTIVE.value,
        server_default=text("'active'"),
    )
    invited_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="SET NULL"),
        nullable=True,
    )
    joined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organisation: Mapped["Organisation"] = relationship(back_populates="members")
