"""ORM models owned by the processing module (PostgreSQL schema app)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.modules.processing.constants import ProcessingJobStatus
from app.shared.base_models import Base, CreatedAtMixin, TimestampMixin, UUIDPrimaryKeyMixin


class ProcessingJob(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Audited PDF processing job tracking browser and isolated cloud worker operations."""

    __tablename__ = "processing_jobs"
    __table_args__ = (
        CheckConstraint("execution_mode IN ('browser', 'cloud')", name="execution_mode"),
        CheckConstraint(
            "status IN ('queued', 'validating', 'processing', 'verifying', "
            "'completed', 'failed', 'cancelled', 'expired')",
            name="status",
        ),
        CheckConstraint(
            "progress_percent >= 0 AND progress_percent <= 100",
            name="progress_range",
        ),
        CheckConstraint("jsonb_typeof(input_summary) = 'object'", name="input_summary_obj"),
        CheckConstraint("jsonb_typeof(parameters) = 'object'", name="parameters_obj"),
        CheckConstraint("jsonb_typeof(result_summary) = 'object'", name="result_summary_obj"),
        Index("ix_processing_jobs_org_created", "organisation_id", text("created_at DESC")),
        Index("ix_processing_jobs_org_status", "organisation_id", "status"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    tool_key: Mapped[str] = mapped_column(String(64), nullable=False)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ProcessingJobStatus.QUEUED.value,
        server_default=text("'queued'"),
    )
    progress_percent: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    input_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    parameters: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    result_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    events: Mapped[list["ProcessingJobEvent"]] = relationship(
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="ProcessingJobEvent.created_at.asc()",
    )
    outputs: Mapped[list["ProcessingOutput"]] = relationship(
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="ProcessingOutput.output_index.asc()",
    )
    errors: Mapped[list["ProcessingError"]] = relationship(
        back_populates="job",
        cascade="all, delete-orphan",
        order_by="ProcessingError.created_at.asc()",
    )


class ProcessingJobEvent(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """State-transition history event emitted during a processing job."""

    __tablename__ = "processing_job_events"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'validating', 'processing', 'verifying', "
            "'completed', 'failed', 'cancelled', 'expired')",
            name="status",
        ),
        CheckConstraint(
            "progress_percent >= 0 AND progress_percent <= 100",
            name="progress_range",
        ),
        Index("ix_processing_job_events_job_created", "job_id", "created_at"),
    )

    job_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.processing_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    progress_percent: Mapped[int] = mapped_column(Integer, nullable=False)
    message: Mapped[str] = mapped_column(String(500), nullable=False)

    job: Mapped["ProcessingJob"] = relationship(back_populates="events")


class ProcessingOutput(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """Verified generated output artifact pointer (PDF or ZIP) in StorageProvider."""

    __tablename__ = "processing_outputs"
    __table_args__ = (
        CheckConstraint("output_index >= 0", name="output_index_nonneg"),
        CheckConstraint("byte_size >= 0", name="byte_size_nonneg"),
        CheckConstraint("sha256_checksum ~ '^[a-f0-9]{64}$'", name="sha256_hex"),
        CheckConstraint("storage_provider IN ('local', 'azure_blob')", name="storage_provider"),
        UniqueConstraint("storage_key", name="uq_processing_outputs_storage_key"),
        Index("ix_processing_outputs_job", "job_id"),
        Index("ix_processing_outputs_org", "organisation_id"),
    )

    job_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.processing_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    output_index: Mapped[int] = mapped_column(Integer, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(100), nullable=False)
    storage_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    page_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )

    job: Mapped["ProcessingJob"] = relationship(back_populates="outputs")


class ProcessingError(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """Sanitized, non-sensitive structured error diagnostic for failed jobs."""

    __tablename__ = "processing_errors"
    __table_args__ = (
        CheckConstraint("jsonb_typeof(details) = 'object'", name="details_obj"),
        Index("ix_processing_errors_job", "job_id"),
    )

    job_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.processing_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    safe_message: Mapped[str] = mapped_column(String(1000), nullable=False)
    retryable: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    job: Mapped["ProcessingJob"] = relationship(back_populates="errors")
