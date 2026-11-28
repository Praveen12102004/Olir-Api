"""Service layer and cross-module contracts for tenant-isolated PDF documents."""

import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.constants import PDF_MIME_TYPE
from app.core.exceptions import (
    AppError,
    BadRequestError,
    NotFoundError,
    PayloadTooLargeError,
    UnprocessableDocumentError,
    UnsupportedMediaTypeError,
)
from app.core.logging import request_id_ctx
from app.engines.pdf import PDFValidationService
from app.integrations.storage import StorageProvider
from app.modules.audit.constants import (
    AUDIT_ACTION_DOCUMENT_DELETED,
    AUDIT_ACTION_DOCUMENT_UPLOADED,
)
from app.modules.audit.service import AuditService
from app.modules.documents.constants import DocumentAccessAction
from app.modules.documents.models import Document, DocumentMetadata, DocumentVersion
from app.modules.documents.repository import DocumentRepository
from app.modules.documents.schemas import (
    DocumentDetailResponse,
    DocumentMetadataResponse,
    DocumentPageBoxResponse,
    DocumentSummaryResponse,
)
from app.modules.organisations.service import OrganisationService
from app.shared.pagination import PaginatedResponse, PaginationParams
from app.shared.permissions import OrganisationRole
from app.shared.utilities.datetime_utils import utc_now
from app.shared.validators import sanitize_display_filename
from app.workers import WorkerDispatcher, WorkerTaskRequest

_UPLOAD_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class DocumentVerifiedRef:
    """Authorized document storage pointer passed cleanly to processing modules."""

    document_id: uuid.UUID
    organisation_id: uuid.UUID
    version_id: uuid.UUID
    title: str
    original_filename: str
    storage_key: str
    byte_size: int
    page_count: int
    is_encrypted: bool


def _to_summary_dto(doc: Document) -> DocumentSummaryResponse:
    warnings_raw = doc.validation_summary.get("warnings")
    warnings = [str(item) for item in warnings_raw] if isinstance(warnings_raw, list) else []
    return DocumentSummaryResponse(
        id=doc.id,
        organisation_id=doc.organisation_id,
        uploaded_by_user_id=doc.uploaded_by_user_id,
        original_filename=doc.original_filename,
        title=doc.title,
        mime_type=doc.mime_type,
        byte_size=doc.byte_size,
        sha256_checksum=doc.sha256_checksum,
        page_count=doc.page_count,
        status=doc.status,
        is_encrypted=doc.is_encrypted,
        has_javascript=doc.has_javascript,
        has_embedded_files=doc.has_embedded_files,
        warnings=warnings,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


def _to_detail_dto(
    doc: Document,
    latest_version: DocumentVersion,
    meta: DocumentMetadata | None,
) -> DocumentDetailResponse:
    summary = _to_summary_dto(doc)
    raw_boxes = meta.page_boxes.get("pages", []) if meta is not None else []
    page_boxes = [
        DocumentPageBoxResponse(
            page_number=int(box["page_number"]),
            width_pt=float(box["width_pt"]),
            height_pt=float(box["height_pt"]),
            rotation=int(box.get("rotation", 0)),
        )
        for box in raw_boxes
        if isinstance(box, dict)
    ]
    meta_dto = DocumentMetadataResponse(
        pdf_version=meta.pdf_version if meta else None,
        author=meta.author if meta else None,
        creator=meta.creator if meta else None,
        producer=meta.producer if meta else None,
        subject=meta.subject if meta else None,
        keywords=meta.keywords if meta else None,
        page_boxes=page_boxes,
        security_flags=dict(meta.security_flags) if meta else {},
    )
    return DocumentDetailResponse(
        **summary.model_dump(),
        latest_version_id=latest_version.id,
        version_number=latest_version.version_number,
        metadata=meta_dto,
    )


async def _read_bounded_upload(upload: UploadFile, *, max_bytes: int) -> bytes:
    """Stream upload in bounded chunks to reject oversized files prior to storage write."""
    if upload.size is not None and upload.size > max_bytes:
        max_mib = round(max_bytes / (1024 * 1024), 1)
        raise PayloadTooLargeError(
            f"File exceeds maximum allowed upload limit of {max_mib} MiB.",
            code="PDF_FILE_TOO_LARGE",
        )

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(_UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            max_mib = round(max_bytes / (1024 * 1024), 1)
            raise PayloadTooLargeError(
                f"File exceeds maximum allowed upload limit of {max_mib} MiB.",
                code="PDF_FILE_TOO_LARGE",
            )
        chunks.append(chunk)
    return b"".join(chunks)


class DocumentService:
    """Coordinates PDF upload validation, isolated inspection, storage, and downloads."""

    def __init__(
        self,
        *,
        storage: StorageProvider,
        dispatcher: WorkerDispatcher,
        settings: Settings,
    ) -> None:
        self._storage = storage
        self._dispatcher = dispatcher
        self._settings = settings
        self._org_service = OrganisationService()
        self._audit_service = AuditService()

    async def upload_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        upload: UploadFile,
        ip_address: str | None = None,
    ) -> DocumentDetailResponse:
        """Validate, inspect in isolated worker, persist object & DB metadata atomically."""
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )

        safe_filename = sanitize_display_filename(upload.filename, default_ext=".pdf")
        if upload.filename and "." in upload.filename:
            ext = "." + upload.filename.rsplit(".", 1)[-1].lower()
            if ext != ".pdf":
                raise UnsupportedMediaTypeError(
                    "Only PDF (.pdf) documents are supported for upload.",
                    code="PDF_EXTENSION_REQUIRED",
                )

        raw_bytes = await _read_bounded_upload(upload, max_bytes=self._settings.max_upload_bytes)
        PDFValidationService.validate_raw_bytes(
            raw_bytes,
            max_upload_bytes=self._settings.max_upload_bytes,
        )

        # Parse and inspect untrusted PDF strictly inside isolated worker subprocess
        worker_result = await self._dispatcher.run_task(
            WorkerTaskRequest(
                operation="inspect_pdf",
                input_blobs=[raw_bytes],
                max_upload_bytes=self._settings.max_upload_bytes,
                max_pdf_pages=self._settings.max_pdf_pages,
                timeout_seconds=self._settings.processing_timeout_seconds,
            )
        )
        if worker_result.status != "ok" or worker_result.inspection is None:
            msg = worker_result.error_message or "PDF structural validation failed."
            code = worker_result.error_code or "PDF_CORRUPTED"
            if worker_result.error_status_code == 413:
                raise PayloadTooLargeError(msg, code=code)
            if worker_result.error_status_code == 415:
                raise UnsupportedMediaTypeError(msg, code=code)
            raise UnprocessableDocumentError(msg, code=code)

        inspection = worker_result.inspection
        doc_id = uuid.uuid4()
        ver_id = uuid.uuid4()
        storage_key = f"org/{organisation_id}/docs/{doc_id}/v/{ver_id}/source.pdf"

        stored_ref = await self._storage.put_bytes(
            storage_key,
            raw_bytes,
            content_type=PDF_MIME_TYPE,
        )

        meta_dict: dict[str, Any] = dict(inspection.get("metadata") or {})
        title = str(meta_dict.get("title") or "").strip() or safe_filename.rsplit(".", 1)[0]
        security_flags = {
            "has_javascript": bool(inspection.get("has_javascript", False)),
            "has_launch_action": bool(inspection.get("has_launch_action", False)),
            "has_open_action": bool(inspection.get("has_open_action", False)),
            "has_embedded_files": bool(inspection.get("has_embedded_files", False)),
        }
        warnings = list(inspection.get("warnings") or [])

        repo = DocumentRepository(session)
        try:
            doc = await repo.create_document(
                document_id=doc_id,
                organisation_id=organisation_id,
                uploaded_by_user_id=user_id,
                original_filename=safe_filename,
                title=title[:255],
                mime_type=PDF_MIME_TYPE,
                file_extension=".pdf",
                byte_size=int(inspection["byte_size"]),
                sha256_checksum=str(inspection["sha256_checksum"]),
                page_count=int(inspection["page_count"]),
                is_encrypted=bool(inspection["is_encrypted"]),
                has_javascript=bool(inspection["has_javascript"]),
                has_embedded_files=bool(inspection["has_embedded_files"]),
                validation_summary={"warnings": warnings},
            )
            version = await repo.create_version(
                version_id=ver_id,
                document_id=doc.id,
                organisation_id=organisation_id,
                version_number=1,
                storage_provider=stored_ref.provider,
                storage_key=stored_ref.key,
                byte_size=stored_ref.byte_size,
                sha256_checksum=doc.sha256_checksum,
                page_count=doc.page_count,
                created_by_user_id=user_id,
            )
            metadata_row = await repo.create_metadata(
                document_id=doc.id,
                organisation_id=organisation_id,
                pdf_version=inspection.get("pdf_version"),
                author=meta_dict.get("author"),
                creator=meta_dict.get("creator"),
                producer=meta_dict.get("producer"),
                subject=meta_dict.get("subject"),
                keywords=meta_dict.get("keywords"),
                page_boxes={"pages": inspection.get("page_boxes") or []},
                security_flags=security_flags,
                extra={"warnings": warnings},
            )
            await repo.append_access_log(
                organisation_id=organisation_id,
                document_id=doc.id,
                actor_user_id=user_id,
                action=DocumentAccessAction.UPLOADED.value,
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                details={"byte_size": doc.byte_size, "page_count": doc.page_count},
            )
            await self._audit_service.record_event(
                session,
                action=AUDIT_ACTION_DOCUMENT_UPLOADED,
                resource_type="document",
                organisation_id=organisation_id,
                actor_user_id=user_id,
                resource_id=doc.id,
                ip_address=ip_address,
                metadata={"page_count": doc.page_count, "byte_size": doc.byte_size},
            )
            await session.commit()
        except Exception:
            await session.rollback()
            await self._storage.delete_object(storage_key)
            raise

        return _to_detail_dto(doc, version, metadata_row)

    async def list_documents(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        search: str | None = None,
        pagination: PaginationParams | None = None,
    ) -> PaginatedResponse[DocumentSummaryResponse]:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        params = pagination or PaginationParams()
        repo = DocumentRepository(session)
        docs, total = await repo.list_active_documents(
            organisation_id=organisation_id,
            search=search,
            limit=params.limit,
            offset=params.offset,
        )
        return PaginatedResponse(
            items=[_to_summary_dto(item) for item in docs],
            total=total,
            limit=params.limit,
            offset=params.offset,
        )

    async def get_document_detail(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
    ) -> DocumentDetailResponse:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        repo = DocumentRepository(session)
        doc = await repo.get_active_document(
            organisation_id=organisation_id,
            document_id=document_id,
        )
        if doc is None or not doc.versions:
            raise NotFoundError("Document not found.", code="DOCUMENT_NOT_FOUND")
        return _to_detail_dto(doc, doc.versions[0], doc.metadata_record)

    async def get_verified_document_ref(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
        minimum_role: OrganisationRole = OrganisationRole.VIEWER,
    ) -> DocumentVerifiedRef:
        """Public cross-module contract returning tenant-verified document storage reference."""
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=minimum_role,
        )
        repo = DocumentRepository(session)
        doc = await repo.get_active_document(
            organisation_id=organisation_id,
            document_id=document_id,
        )
        if doc is None or not doc.versions:
            raise NotFoundError("Document not found.", code="DOCUMENT_NOT_FOUND")
        latest = doc.versions[0]
        return DocumentVerifiedRef(
            document_id=doc.id,
            organisation_id=doc.organisation_id,
            version_id=latest.id,
            title=doc.title,
            original_filename=doc.original_filename,
            storage_key=latest.storage_key,
            byte_size=doc.byte_size,
            page_count=doc.page_count,
            is_encrypted=doc.is_encrypted,
        )

    async def read_document_bytes(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
        access_action: DocumentAccessAction,
        ip_address: str | None = None,
    ) -> tuple[bytes, str]:
        ref = await self.get_verified_document_ref(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            document_id=document_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        raw_bytes = await self._storage.get_bytes(ref.storage_key)
        repo = DocumentRepository(session)
        await repo.append_access_log(
            organisation_id=organisation_id,
            document_id=document_id,
            actor_user_id=user_id,
            action=access_action.value,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
        )
        await session.commit()
        return raw_bytes, ref.original_filename

    async def get_page_thumbnail_png(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
        page_number: int,
        width: int,
    ) -> bytes:
        ref = await self.get_verified_document_ref(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            document_id=document_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        if ref.is_encrypted:
            raise UnprocessableDocumentError(
                "Thumbnails cannot be rendered for encrypted PDFs until unlocked.",
                code="PDF_ENCRYPTED_UNSUPPORTED",
            )
        if page_number < 1 or page_number > ref.page_count:
            raise BadRequestError(
                f"Page {page_number} is outside 1..{ref.page_count}.",
                code="PAGE_OUT_OF_RANGE",
            )

        thumb_key = (
            f"org/{organisation_id}/thumbs/{document_id}/{ref.version_id}/"
            f"p{page_number}_w{width}.png"
        )
        if await self._storage.exists(thumb_key):
            return await self._storage.get_bytes(thumb_key)

        pdf_bytes = await self._storage.get_bytes(ref.storage_key)
        worker_result = await self._dispatcher.run_task(
            WorkerTaskRequest(
                operation="render_thumbnail",
                input_blobs=[pdf_bytes],
                parameters={"page_number": page_number, "width": width},
                timeout_seconds=self._settings.processing_timeout_seconds,
            )
        )
        if worker_result.status != "ok" or not worker_result.artifacts:
            raise AppError(
                worker_result.error_message or "Thumbnail rendering failed.",
                code=worker_result.error_code or "PDF_THUMBNAIL_FAILED",
            )

        png_bytes = worker_result.artifacts[0].data
        await self._storage.put_bytes(thumb_key, png_bytes, content_type="image/png")
        return png_bytes

    async def delete_document(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        document_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )
        repo = DocumentRepository(session)
        doc = await repo.get_active_document(
            organisation_id=organisation_id,
            document_id=document_id,
        )
        if doc is None:
            raise NotFoundError("Document not found.", code="DOCUMENT_NOT_FOUND")

        storage_keys = [ver.storage_key for ver in doc.versions]
        now = utc_now()
        deleted = await repo.soft_delete_document(
            organisation_id=organisation_id,
            document_id=document_id,
            deleted_at=now,
        )
        if not deleted:
            raise NotFoundError("Document not found.", code="DOCUMENT_NOT_FOUND")

        await repo.append_access_log(
            organisation_id=organisation_id,
            document_id=document_id,
            actor_user_id=user_id,
            action=DocumentAccessAction.DELETED.value,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
        )
        await self._audit_service.record_event(
            session,
            action=AUDIT_ACTION_DOCUMENT_DELETED,
            resource_type="document",
            organisation_id=organisation_id,
            actor_user_id=user_id,
            resource_id=document_id,
            ip_address=ip_address,
        )
        await session.commit()

        for key in storage_keys:
            await self._storage.delete_object(key)
