"""ORM models for privacy-isolated advertising (zero links to documents, jobs, or user PII)."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.shared.base_models import Base, CreatedAtMixin, TimestampMixin, UUIDPrimaryKeyMixin


class Advertiser(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Sponsor organization registered strictly within the advertising boundary."""

    __tablename__ = "advertisers"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending_approval', 'active', 'paused', 'archived', 'rejected')",
            name="status",
        ),
        CheckConstraint("char_length(btrim(name)) >= 2", name="name_nonempty"),
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    contact_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    website_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="active",
        server_default=text("'active'"),
    )

    campaigns: Mapped[list["AdCampaign"]] = relationship(
        back_populates="advertiser",
        cascade="all, delete-orphan",
    )


class AdCampaign(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Sponsored campaign bound strictly to an UI lifecycle placement stage."""

    __tablename__ = "ad_campaigns"
    __table_args__ = (
        CheckConstraint("placement IN ('starting', 'processing', 'download')", name="placement"),
        CheckConstraint(
            "status IN ('pending_approval', 'draft', 'active', 'paused', 'ended', 'rejected')",
            name="status",
        ),
        CheckConstraint(
            "approval_status IN ('pending', 'approved', 'rejected')",
            name="approval_status",
        ),
        CheckConstraint("priority >= 1 AND priority <= 1000", name="priority_range"),
        CheckConstraint("cpm_cents >= 0", name="cpm_nonneg"),
        CheckConstraint("cpc_cents >= 0", name="cpc_nonneg"),
        CheckConstraint("flat_fee_cents >= 0", name="flat_fee_nonneg"),
        CheckConstraint("budget_cents IS NULL OR budget_cents >= 0", name="budget_nonneg"),
        Index(
            "ix_ad_campaigns_placement_status_priority",
            "placement",
            "status",
            "priority",
        ),
    )

    advertiser_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.advertisers.id", ondelete="CASCADE"),
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    placement: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="pending_approval",
        server_default=text("'pending_approval'"),
    )
    approval_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )
    reviewed_by_actor_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    rejection_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)
    priority: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=10,
        server_default=text("10"),
    )
    cpm_cents: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    cpc_cents: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    flat_fee_cents: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    budget_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    advertiser: Mapped[Advertiser] = relationship(back_populates="campaigns")
    creatives: Mapped[list["AdCreative"]] = relationship(
        back_populates="campaign",
        cascade="all, delete-orphan",
    )


class AdCreative(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Sponsor creative copy rendered safely in AdSlot without document context."""

    __tablename__ = "ad_creatives"
    __table_args__ = (
        CheckConstraint("char_length(btrim(headline)) >= 3", name="headline_nonempty"),
        CheckConstraint("target_url ~ '^https?://'", name="target_url_http"),
        Index("ix_ad_creatives_campaign_active", "campaign_id", "is_active"),
    )

    campaign_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.ad_campaigns.id", ondelete="CASCADE"),
        nullable=False,
    )
    headline: Mapped[str] = mapped_column(String(140), nullable=False)
    body_text: Mapped[str] = mapped_column(String(300), nullable=False)
    cta_label: Mapped[str] = mapped_column(
        String(48), nullable=False, default="Learn More", server_default=text("'Learn More'")
    )
    target_url: Mapped[str] = mapped_column(String(512), nullable=False)
    badge_text: Mapped[str] = mapped_column(
        String(40), nullable=False, default="SPONSORED", server_default=text("'SPONSORED'")
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )

    campaign: Mapped[AdCampaign] = relationship(back_populates="creatives")


class AdImpression(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """Append-only anonymous placement impression ledger (zero user/document telemetry)."""

    __tablename__ = "ad_impressions"
    __table_args__ = (
        CheckConstraint("placement IN ('starting', 'processing', 'download')", name="placement"),
        Index("ix_ad_impressions_campaign_created", "campaign_id", "created_at"),
    )

    campaign_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.ad_campaigns.id", ondelete="CASCADE"),
        nullable=False,
    )
    creative_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.ad_creatives.id", ondelete="CASCADE"),
        nullable=False,
    )
    placement: Mapped[str] = mapped_column(String(32), nullable=False)
    surface_path: Mapped[str] = mapped_column(
        String(128), nullable=False, default="/", server_default=text("'/'")
    )


class AdClick(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """Append-only anonymous sponsor CTA click ledger (zero user/document telemetry)."""

    __tablename__ = "ad_clicks"
    __table_args__ = (
        CheckConstraint("placement IN ('starting', 'processing', 'download')", name="placement"),
        Index("ix_ad_clicks_campaign_created", "campaign_id", "created_at"),
    )

    campaign_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.ad_campaigns.id", ondelete="CASCADE"),
        nullable=False,
    )
    creative_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.ad_creatives.id", ondelete="CASCADE"),
        nullable=False,
    )
    placement: Mapped[str] = mapped_column(String(32), nullable=False)
    surface_path: Mapped[str] = mapped_column(
        String(128), nullable=False, default="/", server_default=text("'/'")
    )
