"""Service orchestration delegating PDF organization tools through tracked processing jobs."""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.integrations.storage import StorageProvider
from app.modules.pdf_organize.schemas import (
    DeletePagesRequest,
    ExtractPagesRequest,
    MergePdfsRequest,
    ReorderPagesRequest,
    RotatePagesRequest,
    SplitPdfRequest,
)
from app.modules.processing.schemas import ProcessingJobDetailResponse
from app.modules.processing.service import ProcessingService
from app.shared.validators import sanitize_display_filename
from app.workers import WorkerDispatcher


class PdfOrganizeService:
    """Thin tool coordinator invoking ProcessingService for job lifecycle and isolation."""

    def __init__(
        self,
        *,
        storage: StorageProvider,
        dispatcher: WorkerDispatcher,
        settings: Settings,
    ) -> None:
        self._processing = ProcessingService(
            storage=storage,
            dispatcher=dispatcher,
            settings=settings,
        )

    async def delete_pages(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: DeletePagesRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="delete_pages",
            worker_operation="delete_pages",
            document_ids=[payload.document_id],
            parameters={
                "pages_to_delete": payload.pages_to_delete,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def reorder_pages(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: ReorderPagesRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="reorder_pages",
            worker_operation="reorder_pages",
            document_ids=[payload.document_id],
            parameters={
                "page_order": payload.page_order,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def rotate_pages(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: RotatePagesRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        serialized_rotations = (
            {str(k): int(v) for k, v in payload.page_rotations.items()}
            if payload.page_rotations
            else None
        )
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="rotate_pages",
            worker_operation="rotate_pages",
            document_ids=[payload.document_id],
            parameters={
                "page_rotations": serialized_rotations,
                "rotate_all_degrees": payload.rotate_all_degrees,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def extract_pages(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: ExtractPagesRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="extract_pages",
            worker_operation="extract_pages",
            document_ids=[payload.document_id],
            parameters={
                "pages": payload.pages,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def merge_pdfs(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: MergePdfsRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="merge_pdfs",
            worker_operation="merge_pdfs",
            document_ids=payload.document_ids,
            parameters={"output_filename": out_name},
            ip_address=ip_address,
        )

    async def split_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: SplitPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        safe_prefix = sanitize_display_filename(payload.output_prefix or "split", default_ext="")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="split_pdf",
            worker_operation="split_pdf",
            document_ids=[payload.document_id],
            parameters={
                "mode": payload.mode,
                "ranges": payload.ranges,
                "output_prefix": safe_prefix,
                "include_zip": payload.include_zip,
            },
            ip_address=ip_address,
        )
