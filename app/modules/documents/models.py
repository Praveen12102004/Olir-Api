"""ORM models owned by the documents module (PostgreSQL schema app)."""

import uuid
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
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
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.modules.documents.constants import DocumentStatus
from app.shared.base_models import Base, CreatedAtMixin, TimestampMixin, UUIDPrimaryKeyMixin


class Document(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Tenant-owned document record; binary PDF bytes live exclusively in StorageProvider."""

    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint(
            "status IN ('uploading', 'validating', 'ready', 'failed', 'deleted')",
            name="status",
        ),
        CheckConstraint("byte_size > 0", name="byte_size_positive"),
        CheckConstraint("page_count >= 0", name="page_count_nonneg"),
        CheckConstraint("sha256_checksum ~ '^[a-f0-9]{64}$'", name="sha256_hex"),
        CheckConstraint(
            "jsonb_typeof(validation_summary) = 'object'", name="validation_summary_obj"
        ),
        CheckConstraint(
            "(status = 'deleted' AND deleted_at IS NOT NULL) "
            "OR (status <> 'deleted' AND deleted_at IS NULL)",
            name="deleted_consistency",
        ),
        Index(
            "ix_documents_org_created",
            "organisation_id",
            text("created_at DESC"),
            postgresql_where=text("deleted_at IS NULL AND status <> 'deleted'"),
        ),
        Index("ix_documents_org_status", "organisation_id", "status"),
        Index("ix_documents_sha256", "sha256_checksum"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    uploaded_by_user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    source_job_id: Mapped[uuid.UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(100), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(16), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    page_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=DocumentStatus.READY.value,
        server_default=text("'ready'"),
    )
    is_encrypted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    has_javascript: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    has_embedded_files: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    validation_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    versions: Mapped[list["DocumentVersion"]] = relationship(
        back_populates="document",
        cascade="all, delete-orphan",
        order_by="DocumentVersion.version_number.desc()",
    )
    metadata_record: Mapped["DocumentMetadata | None"] = relationship(
        back_populates="document",
        uselist=False,
        cascade="all, delete-orphan",
    )


class DocumentVersion(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """Immutable binary version descriptor pointing to object storage."""

    __tablename__ = "document_versions"
    __table_args__ = (
        CheckConstraint("version_number >= 1", name="version_number_positive"),
        CheckConstraint("byte_size > 0", name="byte_size_positive"),
        CheckConstraint("page_count >= 0", name="page_count_nonneg"),
        CheckConstraint("sha256_checksum ~ '^[a-f0-9]{64}$'", name="sha256_hex"),
        CheckConstraint("storage_provider IN ('local', 'azure_blob')", name="storage_provider"),
        UniqueConstraint("document_id", "version_number", name="uq_document_versions_doc_ver"),
        UniqueConstraint("storage_key", name="uq_document_versions_storage_key"),
        Index("ix_document_versions_doc", "document_id"),
    )

    document_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    page_count: Mapped[int] = mapped_column(Integer, nullable=False)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="RESTRICT"),
        nullable=False,
    )

    document: Mapped["Document"] = relationship(back_populates="versions")


class DocumentMetadata(Base, TimestampMixin):
    """Inspected structural, geometry, and security metadata for a document."""

    __tablename__ = "document_metadata"
    __table_args__ = (
        CheckConstraint("jsonb_typeof(page_boxes) = 'object'", name="page_boxes_obj"),
        CheckConstraint("jsonb_typeof(security_flags) = 'object'", name="security_flags_obj"),
        CheckConstraint("jsonb_typeof(extra) = 'object'", name="extra_obj"),
        Index("ix_document_metadata_org", "organisation_id"),
    )

    document_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.documents.id", ondelete="CASCADE"),
        primary_key=True,
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    pdf_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    author: Mapped[str | None] = mapped_column(String(512), nullable=True)
    creator: Mapped[str | None] = mapped_column(String(512), nullable=True)
    producer: Mapped[str | None] = mapped_column(String(512), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    keywords: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    page_boxes: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    security_flags: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    extra: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )

    document: Mapped["Document"] = relationship(back_populates="metadata_record")


class DocumentAccessLog(Base, UUIDPrimaryKeyMixin, CreatedAtMixin):
    """Append-only document access audit trail (no update/delete for runtime DB role)."""

    __tablename__ = "document_access_logs"
    __table_args__ = (
        CheckConstraint(
            "action IN ('uploaded', 'previewed', 'downloaded', 'deleted', 'exported')",
            name="action",
        ),
        CheckConstraint("jsonb_typeof(details) = 'object'", name="details_obj"),
        Index("ix_document_access_logs_doc_created", "document_id", text("created_at DESC")),
        Index("ix_document_access_logs_org_created", "organisation_id", text("created_at DESC")),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.organisations.id", ondelete="RESTRICT"),
        nullable=False,
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("app.users.id", ondelete="SET NULL"),
        nullable=True,
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[IPv4Address | IPv6Address | str | None] = mapped_column(INET, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
