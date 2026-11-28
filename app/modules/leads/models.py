"""ORM model for B2B workspace, enterprise API, newsletter, and sponsor lead inquiries."""

from sqlalchemy import CheckConstraint, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class LeadInquiry(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Inbound prospective partner, sponsor, or enterprise workspace inquiry."""

    __tablename__ = "lead_inquiries"
    __table_args__ = (
        CheckConstraint("char_length(btrim(name)) >= 2", name="name_nonempty"),
        CheckConstraint(
            "char_length(btrim(email)) >= 5 AND position('@' in email) > 1",
            name="email_format",
        ),
        CheckConstraint(
            "interest_type IN ('sponsor', 'business_workspace', 'enterprise_api', 'newsletter')",
            name="interest_type",
        ),
        CheckConstraint(
            "status IN ('new', 'contacted', 'qualified', 'archived')",
            name="status",
        ),
        CheckConstraint("estimated_deal_cents >= 0", name="estimated_deal_nonneg"),
        Index("ix_lead_inquiries_status_created", "status", "created_at"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    company: Mapped[str | None] = mapped_column(String(120), nullable=True)
    interest_type: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
        default="sponsor",
        server_default=text("'sponsor'"),
    )
    message: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    source_path: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        default="/",
        server_default=text("'/'"),
    )
    estimated_deal_cents: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="new",
        server_default=text("'new'"),
    )
    client_ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
