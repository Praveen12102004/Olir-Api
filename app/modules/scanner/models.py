"""ORM model for ephemeral mobile-to-desktop QR scanner rooms."""

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.shared.base_models import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ScannerRoom(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Stores ephemeral scanner room pairing hash and sanitized JPEG frame references."""

    __tablename__ = "scanner_rooms"

    pairing_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    frame_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    frames_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
