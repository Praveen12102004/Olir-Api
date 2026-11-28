"""ORM model for approval-gated B2B Partner API keys (privacy-isolated from doc payloads)."""

from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class PartnerApiKey(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Partner developer API key request and metered usage counter gated by Admin approval."""

    __tablename__ = "partner_api_keys"
    __table_args__ = (
        CheckConstraint("char_length(btrim(company_name)) >= 2", name="company_nonempty"),
        CheckConstraint(
            "char_length(btrim(contact_email)) >= 5 AND position('@' in contact_email) > 1",
            name="email_format",
        ),
        CheckConstraint(
            "plan_tier IN ('sandbox_free', 'growth_metered', 'enterprise_unlimited')",
            name="plan_tier",
        ),
        CheckConstraint(
            "approval_status IN ('pending', 'approved', 'rejected', 'revoked')",
            name="approval_status",
        ),
        CheckConstraint("monthly_price_cents >= 0", name="price_nonneg"),
        CheckConstraint(
            "rate_limit_per_minute >= 1 AND rate_limit_per_minute <= 5000",
            name="rate_limit_range",
        ),
        CheckConstraint("requests_count >= 0", name="requests_nonneg"),
        Index("ix_partner_api_keys_status", "approval_status", "created_at"),
    )

    company_name: Mapped[str] = mapped_column(String(120), nullable=False)
    contact_email: Mapped[str] = mapped_column(String(255), nullable=False)
    use_case: Mapped[str | None] = mapped_column(String(300), nullable=True)
    key_prefix: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    plan_tier: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="growth_metered",
        server_default=text("'growth_metered'"),
    )
    approval_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="pending",
        server_default=text("'pending'"),
    )
    monthly_price_cents: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    rate_limit_per_minute: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=60,
        server_default=text("60"),
    )
    requests_count: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
