"""ORM model for persisted community tool reviews (app.reviews)."""

import uuid

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Review(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Moderated public feedback submitted on PDFOLIR tools."""

    __tablename__ = "reviews"
    __table_args__ = (
        CheckConstraint("rating >= 1 AND rating <= 5", name="rating_range"),
        CheckConstraint(
            "moderation_status IN ('published', 'hidden', 'flagged')",
            name="moderation_status",
        ),
        CheckConstraint(
            "char_length(btrim(author_name)) >= 1 AND char_length(author_name) <= 80",
            name="author_name_len",
        ),
        CheckConstraint(
            "char_length(btrim(comment)) >= 5 AND char_length(comment) <= 1000",
            name="comment_len",
        ),
        Index(
            "ix_reviews_status_created",
            "moderation_status",
            text("created_at DESC"),
        ),
    )

    author_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="SET NULL"),
        nullable=True,
    )
    author_name: Mapped[str] = mapped_column(String(80), nullable=False)
    rating: Mapped[int] = mapped_column(Integer, nullable=False)
    tool_used: Mapped[str] = mapped_column(String(80), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False)
    moderation_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="published",
        server_default=text("'published'"),
    )
    client_ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
