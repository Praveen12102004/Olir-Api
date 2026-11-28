"""ORM model for zero-knowledge ephemeral file shares."""

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class EphemeralShare(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Stores metadata & object-storage key for client-side AES-256-GCM encrypted payloads."""

    __tablename__ = "ephemeral_shares"

    storage_key: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_filename: Mapped[str] = mapped_column(
        String(255), nullable=False, default="document.pdf"
    )
    mime_type: Mapped[str] = mapped_column(String(120), nullable=False, default="application/pdf")
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    iv_b64: Mapped[str] = mapped_column(String(64), nullable=False)
    remaining_downloads: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    max_downloads: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
