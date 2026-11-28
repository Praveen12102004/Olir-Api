"""ORM models owned by administration (platform controls, dynamic features, revenue ledger)."""

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.shared.utilities.datetime_utils import utc_now


class PlatformControl(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Singleton platform control flags managed by authenticated platform administrators."""

    __tablename__ = "platform_controls"
    __table_args__ = (
        CheckConstraint("char_length(btrim(control_key)) >= 1", name="control_key_nonempty"),
        CheckConstraint(
            "ad_rotation_interval_seconds >= 3 AND ad_rotation_interval_seconds <= 120",
            name="ad_rotation_interval_bounds",
        ),
    )

    control_key: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        unique=True,
        default="global",
        server_default=text("'global'"),
    )
    maintenance_mode: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    maintenance_message: Mapped[str | None] = mapped_column(String(300), nullable=True)
    public_uploads_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    public_reviews_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    public_leads_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    zero_knowledge_shares_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    ads_global_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    ad_slot_starting_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    ad_slot_processing_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    ad_slot_download_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    ad_rotation_interval_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=8,
        server_default=text("8"),
    )


class PlatformFeature(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Admin-managed feature & tool registry supporting dynamic launches and maintenance locks."""

    __tablename__ = "platform_features"
    __table_args__ = (
        CheckConstraint("feature_key ~ '^[a-z0-9][a-z0-9_-]{1,62}$'", name="feature_key_format"),
        CheckConstraint(
            "category IN ('organize', 'convert-from-pdf', 'convert-to-pdf', "
            "'edit', 'security', 'optimize', 'ai', 'platform')",
            name="category",
        ),
        CheckConstraint(
            "execution_mode IN ('browser', 'cloud', 'hybrid', 'roadmap')",
            name="execution_mode",
        ),
        CheckConstraint(
            "status IN ('live', 'beta', 'coming-soon', 'maintenance', 'disabled')",
            name="status",
        ),
        CheckConstraint("icon_bg ~ '^#[0-9A-Fa-f]{6}$'", name="icon_bg_hex"),
        CheckConstraint("route_path ~ '^/[A-Za-z0-9/_-]*$'", name="route_path_safe"),
        Index("ix_platform_features_status_order", "status", "sort_order"),
    )

    feature_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    label: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str] = mapped_column(String(300), nullable=False)
    category: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="platform",
        server_default=text("'platform'"),
    )
    icon: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="sparkles",
        server_default=text("'sparkles'"),
    )
    icon_bg: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="#8B5CF6",
        server_default=text("'#8B5CF6'"),
    )
    route_path: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        default="/tools",
        server_default=text("'/tools'"),
    )
    execution_mode: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="hybrid",
        server_default=text("'hybrid'"),
    )
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="live",
        server_default=text("'live'"),
    )
    is_new: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    is_public: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    sort_order: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=100,
        server_default=text("100"),
    )


class RevenueEntry(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Privacy-isolated sponsorship, ad-settlement, grant, and B2B revenue ledger."""

    __tablename__ = "revenue_entries"
    __table_args__ = (
        CheckConstraint("char_length(btrim(title)) >= 2", name="title_nonempty"),
        CheckConstraint("amount_cents >= 0", name="amount_nonneg"),
        CheckConstraint(
            "source_type IN ('sponsor_deal', 'ad_settlement', "
            "'enterprise_license', 'partner_api', 'support_grant')",
            name="source_type",
        ),
        CheckConstraint(
            "billing_cycle IN ('one_time', 'monthly', 'annual')",
            name="billing_cycle",
        ),
        CheckConstraint(
            "status IN ('received', 'pending', 'refunded')",
            name="status",
        ),
        Index("ix_revenue_entries_status_recorded", "status", "recorded_at"),
    )

    title: Mapped[str] = mapped_column(String(140), nullable=False)
    source_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="sponsor_deal",
        server_default=text("'sponsor_deal'"),
    )
    counterparty: Mapped[str | None] = mapped_column(String(120), nullable=True)
    amount_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    currency: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        default="USD",
        server_default=text("'USD'"),
    )
    billing_cycle: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="one_time",
        server_default=text("'one_time'"),
    )
    status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="received",
        server_default=text("'received'"),
    )
    reference_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    notes: Mapped[str | None] = mapped_column(String(500), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=text("CURRENT_TIMESTAMP"),
    )
