"""ORM model for workspace reusable PDF workflow pipelines (app.workflow_templates)."""

import uuid
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Index, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class WorkflowTemplate(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Saved sequence of PDF operations owned by a tenant workspace."""

    __tablename__ = "workflow_templates"
    __table_args__ = (
        CheckConstraint("jsonb_typeof(steps) = 'array'", name="steps_array"),
        CheckConstraint("char_length(btrim(name)) >= 2", name="name_nonempty"),
        Index("ix_workflow_templates_org_active", "organisation_id", "is_active"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(400), nullable=True)
    steps: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
