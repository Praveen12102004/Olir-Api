"""SQLAlchemy 2.x DeclarativeBase and reusable column mixins scoped to schema 'app'."""

import uuid
from datetime import datetime

from sqlalchemy import DateTime, MetaData, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.core.constants import APP_SCHEMA

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

app_metadata = MetaData(schema=APP_SCHEMA, naming_convention=NAMING_CONVENTION)


class Base(DeclarativeBase):
    """Base ORM class binding all platform tables to PostgreSQL schema 'app'."""

    metadata = app_metadata


class UUIDPrimaryKeyMixin:
    """Provides a native PostgreSQL UUID primary key with server and Python defaults."""

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )


class CreatedAtMixin:
    """Provides immutable TIMESTAMPTZ creation timestamp."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
    )


class TimestampMixin(CreatedAtMixin):
    """Provides TIMESTAMPTZ created_at and trigger-maintained updated_at."""

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("CURRENT_TIMESTAMP"),
    )
