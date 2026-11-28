"""Typed SQLAlchemy 2.x data access layer for the documents module."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.modules.documents.constants import DocumentStatus
from app.modules.documents.models import (
    Document,
    DocumentAccessLog,
    DocumentMetadata,
    DocumentVersion,
)


class DocumentRepository:
    """Scoped database persistence for tenant-isolated document records."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_document(
        self,
        *,
        document_id: uuid.UUID,
        organisation_id: uuid.UUID,
        uploaded_by_user_id: uuid.UUID,
        original_filename: str,
        title: str,
        mime_type: str,
        file_extension: str,
        byte_size: int,
        sha256_checksum: str,
        page_count: int,
        is_encrypted: bool,
        has_javascript: bool,
        has_embedded_files: bool,
        validation_summary: dict[str, Any],
        source_job_id: uuid.UUID | None = None,
    ) -> Document:
        doc = Document(
            id=document_id,
            organisation_id=organisation_id,
            uploaded_by_user_id=uploaded_by_user_id,
            source_job_id=source_job_id,
            original_filename=original_filename,
            title=title,
            mime_type=mime_type,
            file_extension=file_extension,
            byte_size=byte_size,
            sha256_checksum=sha256_checksum,
            page_count=page_count,
            status=DocumentStatus.READY.value,
            is_encrypted=is_encrypted,
            has_javascript=has_javascript,
            has_embedded_files=has_embedded_files,
            validation_summary=validation_summary,
        )
        self._session.add(doc)
        await self._session.flush()
        return doc

    async def create_version(
        self,
        *,
        version_id: uuid.UUID,
        document_id: uuid.UUID,
        organisation_id: uuid.UUID,
        version_number: int,
        storage_provider: str,
        storage_key: str,
        byte_size: int,
        sha256_checksum: str,
        page_count: int,
        created_by_user_id: uuid.UUID,
    ) -> DocumentVersion:
        version = DocumentVersion(
            id=version_id,
            document_id=document_id,
            organisation_id=organisation_id,
            version_number=version_number,
            storage_provider=storage_provider,
            storage_key=storage_key,
            byte_size=byte_size,
            sha256_checksum=sha256_checksum,
            page_count=page_count,
            created_by_user_id=created_by_user_id,
        )
        self._session.add(version)
        await self._session.flush()
        return version

    async def create_metadata(
        self,
        *,
        document_id: uuid.UUID,
        organisation_id: uuid.UUID,
        pdf_version: str | None,
        author: str | None,
        creator: str | None,
        producer: str | None,
        subject: str | None,
        keywords: str | None,
        page_boxes: dict[str, Any],
        security_flags: dict[str, Any],
        extra: dict[str, Any],
    ) -> DocumentMetadata:
        meta = DocumentMetadata(
            document_id=document_id,
            organisation_id=organisation_id,
            pdf_version=pdf_version,
            author=author,
            creator=creator,
            producer=producer,
            subject=subject,
            keywords=keywords,
            page_boxes=page_boxes,
            security_flags=security_flags,
            extra=extra,
        )
        self._session.add(meta)
        await self._session.flush()
        return meta

    async def append_access_log(
        self,
        *,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
        actor_user_id: uuid.UUID | None,
        action: str,
        request_id: str | None,
        ip_address: str | None,
        details: dict[str, Any] | None = None,
    ) -> DocumentAccessLog:
        entry = DocumentAccessLog(
            organisation_id=organisation_id,
            document_id=document_id,
            actor_user_id=actor_user_id,
            action=action,
            request_id=request_id,
            ip_address=ip_address,
            details=details or {},
        )
        self._session.add(entry)
        await self._session.flush()
        return entry

    async def get_active_document(
        self,
        *,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
    ) -> Document | None:
        stmt = (
            select(Document)
            .where(
                Document.id == document_id,
                Document.organisation_id == organisation_id,
                Document.deleted_at.is_(None),
                Document.status != DocumentStatus.DELETED.value,
            )
            .options(
                selectinload(Document.versions),
                selectinload(Document.metadata_record),
            )
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_active_documents(
        self,
        *,
        organisation_id: uuid.UUID,
        search: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Document], int]:
        base_filter = [
            Document.organisation_id == organisation_id,
            Document.deleted_at.is_(None),
            Document.status != DocumentStatus.DELETED.value,
        ]
        if search:
            cleaned = f"%{search.strip()}%"
            base_filter.append(
                Document.title.ilike(cleaned) | Document.original_filename.ilike(cleaned)
            )

        count_stmt = select(func.count(Document.id)).where(*base_filter)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(Document)
            .where(*base_filter)
            .order_by(Document.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        docs = list((await self._session.execute(rows_stmt)).scalars().all())
        return docs, total

    async def soft_delete_document(
        self,
        *,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
        deleted_at: datetime,
    ) -> bool:
        stmt = (
            update(Document)
            .where(
                Document.id == document_id,
                Document.organisation_id == organisation_id,
                Document.deleted_at.is_(None),
            )
            .values(
                status=DocumentStatus.DELETED.value,
                deleted_at=deleted_at,
                updated_at=deleted_at,
            )
        )
        result = await self._session.execute(stmt)
        return int(getattr(result, "rowcount", 0) or 0) > 0
