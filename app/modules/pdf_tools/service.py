"""Service orchestration for workspace PDF tools and stateless isolated public execution."""

import json
import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import (
    BadRequestError,
    PayloadTooLargeError,
    ServiceUnavailableError,
    UnprocessableDocumentError,
)
from app.integrations.storage import StorageProvider
from app.modules.pdf_tools.schemas import (
    AutoFixQaRequest,
    ComparePdfsRequest,
    CompressPdfRequest,
    ConvertFromPdfRequest,
    FillFormsRequest,
    InspectDocumentAnalysisRequest,
    OcrPdfRequest,
    ProtectPdfRequest,
    RedactPdfRequest,
    RepairPdfRequest,
    SanitizePdfRequest,
    SignPdfSimpleRequest,
    UnlockPdfRequest,
)
from app.modules.processing.schemas import ProcessingJobDetailResponse
from app.modules.processing.service import ProcessingService
from app.shared.validators import sanitize_display_filename
from app.workers import WorkerDispatcher, WorkerTaskRequest
from app.workers.contracts import WorkerArtifactPayload, WorkerOperation

_READ_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class PublicOpSpec:
    worker_operation: WorkerOperation
    tool_key: str
    min_files: int
    max_files: int
    analysis_only: bool = False


_PUBLIC_OP_SPECS: dict[str, PublicOpSpec] = {
    "protect_pdf": PublicOpSpec("protect_pdf", "protect_pdf", 1, 1),
    "unlock_pdf": PublicOpSpec("unlock_pdf", "unlock_pdf", 1, 1),
    "sanitize_pdf": PublicOpSpec("sanitize_pdf", "sanitize_pdf", 1, 1),
    "redact_pdf": PublicOpSpec("redact_pdf", "redact_pdf", 1, 1),
    "inspect_pii": PublicOpSpec("inspect_pii", "pii_shield", 1, 1, analysis_only=True),
    "compress_pdf": PublicOpSpec("compress_pdf", "compress_pdf", 1, 1),
    "repair_pdf": PublicOpSpec("repair_pdf", "repair_pdf", 1, 1),
    "auto_fix_health": PublicOpSpec("auto_fix_health", "pdf_qa", 1, 1),
    "pdf_to_docx": PublicOpSpec("pdf_to_docx", "convert_office", 1, 1),
    "pdf_to_xlsx": PublicOpSpec("pdf_to_xlsx", "convert_office", 1, 1),
    "pdf_to_pptx": PublicOpSpec("pdf_to_pptx", "convert_office", 1, 1),
    "pdf_to_structured_text": PublicOpSpec("pdf_to_structured_text", "convert_office", 1, 1),
    "pdf_to_images": PublicOpSpec("pdf_to_images", "convert_office", 1, 1),
    "pdf_to_pdfa": PublicOpSpec("pdf_to_pdfa", "convert_office", 1, 1),
    "office_to_pdf": PublicOpSpec("office_to_pdf", "convert_office", 1, 1),
    "markup_to_pdf": PublicOpSpec("markup_to_pdf", "convert_office", 1, 1),
    "zip_to_pdf": PublicOpSpec("zip_to_pdf", "convert_office", 1, 1),
    "images_to_pdf": PublicOpSpec("images_to_pdf", "convert_office", 1, 20),
    "url_to_pdf": PublicOpSpec("url_to_pdf", "convert_office", 0, 1),
    "ocr_pdf": PublicOpSpec("ocr_pdf", "ocr_pdf", 1, 1),
    "ocr_page_words": PublicOpSpec("ocr_page_words", "ocr_pdf", 1, 1, analysis_only=True),
    "compare_pdfs": PublicOpSpec("compare_pdfs", "compare_pdfs", 2, 2),
    "inspect_pdf_health": PublicOpSpec("inspect_pdf_health", "pdf_qa", 1, 1, analysis_only=True),
    "extract_intelligence": PublicOpSpec(
        "extract_intelligence", "extract_intelligence", 1, 1, analysis_only=True
    ),
    "chat_with_pdf": PublicOpSpec(
        "chat_with_pdf", "extract_intelligence", 1, 1, analysis_only=True
    ),
    "generate_questions": PublicOpSpec(
        "generate_questions", "extract_intelligence", 1, 1, analysis_only=True
    ),
    "extract_translation_segments": PublicOpSpec(
        "extract_translation_segments", "ai_translate", 1, 1, analysis_only=True
    ),
    "flatten_pdf": PublicOpSpec("flatten_pdf", "flatten_pdf", 1, 1),
    "fit_target_size": PublicOpSpec("fit_target_size", "compress_pdf", 1, 1),
    "smart_clean": PublicOpSpec("smart_clean", "smart_clean", 1, 2),
    "safe_send_shield": PublicOpSpec("safe_send_shield", "pii_shield", 1, 1),
    "inspect_forms": PublicOpSpec("inspect_forms", "pdf_forms", 1, 1, analysis_only=True),
    "fill_forms": PublicOpSpec("fill_forms", "pdf_forms", 1, 1),
    "sign_pdf": PublicOpSpec("sign_pdf", "sign_pdf", 1, 1),
    "watermark_pdf": PublicOpSpec("watermark_pdf", "watermark_pdf", 1, 1),
    "page_numbers": PublicOpSpec("page_numbers", "page_numbers", 1, 1),
}

_CONVERT_MAP: dict[str, tuple[WorkerOperation, dict[str, Any], str]] = {
    "docx": ("pdf_to_docx", {}, ".docx"),
    "xlsx": ("pdf_to_xlsx", {}, ".xlsx"),
    "pptx": ("pdf_to_pptx", {}, ".pptx"),
    "html": ("pdf_to_structured_text", {"target_format": "html"}, ".html"),
    "markdown": ("pdf_to_structured_text", {"target_format": "markdown"}, ".md"),
    "csv": ("pdf_to_structured_text", {"target_format": "csv"}, ".csv"),
    "json": ("pdf_to_structured_text", {"target_format": "json"}, ".json"),
    "images_jpeg": ("pdf_to_images", {"image_format": "jpeg", "mode": "pages"}, ".zip"),
    "images_png": ("pdf_to_images", {"image_format": "png", "mode": "pages"}, ".zip"),
    "embedded_images": ("pdf_to_images", {"image_format": "png", "mode": "embedded"}, ".zip"),
    "pdfa": ("pdf_to_pdfa", {}, ".pdf"),
}


@dataclass(frozen=True, slots=True)
class PublicExecutionResult:
    """Result returned by stateless isolated-worker public endpoint."""

    analysis_only: bool
    operation: str
    duration_ms: int
    inspection: dict[str, Any] | None
    artifact: WorkerArtifactPayload | None


async def _read_bounded_upload(upload: UploadFile, max_bytes: int) -> bytes:
    """Read UploadFile in chunks enforcing strict byte caps before full buffering."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(_READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded file exceeds maximum cap ({max_bytes // (1024 * 1024)} MiB).",
                code="PAYLOAD_TOO_LARGE",
            )
        chunks.append(chunk)
    return b"".join(chunks)


class PdfToolsService:
    """Orchestrates workspace ProcessingService jobs AND stateless isolated sandbox runs."""

    def __init__(
        self,
        *,
        storage: StorageProvider,
        dispatcher: WorkerDispatcher,
        settings: Settings,
    ) -> None:
        self._dispatcher = dispatcher
        self._settings = settings
        self._processing = ProcessingService(
            storage=storage,
            dispatcher=dispatcher,
            settings=settings,
        )

    async def protect_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: ProtectPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="protect_pdf",
            worker_operation="protect_pdf",
            document_ids=[payload.document_id],
            parameters={
                "user_password": payload.user_password,
                "owner_password": payload.owner_password,
                "allow_printing": payload.allow_printing,
                "allow_copying": payload.allow_copying,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def unlock_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: UnlockPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="unlock_pdf",
            worker_operation="unlock_pdf",
            document_ids=[payload.document_id],
            parameters={"password": payload.password, "output_filename": out_name},
            ip_address=ip_address,
            allow_encrypted_input=True,
        )

    async def sanitize_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: SanitizePdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="sanitize_pdf",
            worker_operation="sanitize_pdf",
            document_ids=[payload.document_id],
            parameters={
                "strip_javascript": payload.strip_javascript,
                "strip_embedded_files": payload.strip_embedded_files,
                "strip_metadata": payload.strip_metadata,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def redact_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: RedactPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="redact_pdf",
            worker_operation="redact_pdf",
            document_ids=[payload.document_id],
            parameters={
                "terms": payload.terms,
                "page_boxes": [b.model_dump() for b in payload.page_boxes],
                "wipe_metadata": payload.wipe_metadata,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def compress_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: CompressPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="compress_pdf",
            worker_operation="compress_pdf",
            document_ids=[payload.document_id],
            parameters={"level": payload.level, "output_filename": out_name},
            ip_address=ip_address,
        )

    async def repair_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: RepairPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="repair_pdf",
            worker_operation="repair_pdf",
            document_ids=[payload.document_id],
            parameters={"output_filename": out_name},
            ip_address=ip_address,
            allow_encrypted_input=True,
        )

    async def convert_from_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: ConvertFromPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        worker_op, extra_params, ext = _CONVERT_MAP[payload.target_format]
        out_name = sanitize_display_filename(payload.output_filename, default_ext=ext)
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="convert_office",
            worker_operation=worker_op,
            document_ids=[payload.document_id],
            parameters={**extra_params, "output_filename": out_name},
            ip_address=ip_address,
        )

    async def compare_pdfs(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: ComparePdfsRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(
            payload.output_filename or "comparison_report.pdf",
            default_ext=".pdf",
        )
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="compare_pdfs",
            worker_operation="compare_pdfs",
            document_ids=[payload.left_document_id, payload.right_document_id],
            parameters={"output_filename": out_name},
            ip_address=ip_address,
        )

    async def ocr_pdf(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: OcrPdfRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="ocr_pdf",
            worker_operation="ocr_pdf",
            document_ids=[payload.document_id],
            parameters={"language": payload.language, "output_filename": out_name},
            ip_address=ip_address,
        )

    async def run_analysis_job(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: InspectDocumentAnalysisRequest,
        tool_key: str,
        worker_operation: WorkerOperation,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key=tool_key,
            worker_operation=worker_operation,
            document_ids=[payload.document_id],
            parameters={"max_sentences": payload.max_sentences},
            ip_address=ip_address,
            require_artifacts=False,
        )

    async def auto_fix_pdf_health(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: AutoFixQaRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(
            payload.output_filename or "fixed_healthy.pdf", default_ext=".pdf"
        )
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="pdf_qa",
            worker_operation="auto_fix_health",
            document_ids=[payload.document_id],
            parameters={
                "target_page_size": payload.target_page_size,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def fill_forms(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: FillFormsRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="pdf_forms",
            worker_operation="fill_forms",
            document_ids=[payload.document_id],
            parameters={"field_values": payload.field_values, "output_filename": out_name},
            ip_address=ip_address,
        )

    async def sign_pdf_simple(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: SignPdfSimpleRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        out_name = sanitize_display_filename(payload.output_filename, default_ext=".pdf")
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="sign_pdf",
            worker_operation="sign_pdf",
            document_ids=[payload.document_id],
            parameters={
                "signer_name": payload.signer_name,
                "signer_email": payload.signer_email,
                "reason": payload.reason,
                "page_number": payload.page_number,
                "add_audit_page": payload.add_audit_page,
                "output_filename": out_name,
            },
            ip_address=ip_address,
        )

    async def execute_public_stateless(
        self,
        *,
        operation: str,
        params_json: str,
        uploads: list[UploadFile],
    ) -> PublicExecutionResult:
        """Execute an isolated stateless worker task without persisting documents or PII."""
        spec = _PUBLIC_OP_SPECS.get(operation)
        if spec is None:
            raise BadRequestError(
                f"Unsupported public worker operation '{operation}'.",
                code="UNSUPPORTED_OPERATION",
            )
        if len(params_json) > 32_768:
            raise BadRequestError("Parameters payload too large.", code="PARAMS_TOO_LARGE")
        try:
            raw_params = json.loads(params_json or "{}")
        except json.JSONDecodeError as exc:
            raise BadRequestError(
                "Invalid JSON in params_json.", code="INVALID_PARAMS_JSON"
            ) from exc
        if not isinstance(raw_params, dict):
            raise BadRequestError(
                "params_json must decode to a JSON object.", code="INVALID_PARAMS_JSON"
            )

        if len(uploads) < spec.min_files or len(uploads) > spec.max_files:
            raise BadRequestError(
                f"Operation '{operation}' requires {spec.min_files}..{spec.max_files} file(s).",
                code="INVALID_FILE_COUNT",
            )

        input_blobs: list[bytes] = []
        total_upload_bytes = 0
        max_total = self._settings.max_upload_bytes
        first_filename = uploads[0].filename if uploads else None

        for up in uploads:
            blob = await _read_bounded_upload(up, max_total)
            total_upload_bytes += len(blob)
            if total_upload_bytes > max_total:
                raise PayloadTooLargeError(
                    "Combined upload size exceeds limit.", code="PAYLOAD_TOO_LARGE"
                )
            if not blob:
                raise BadRequestError("Empty file uploaded.", code="EMPTY_FILE")
            input_blobs.append(blob)

        params = dict(raw_params)
        if (
            operation in {"office_to_pdf", "markup_to_pdf"}
            and "source_format" not in params
            and first_filename
            and "." in first_filename
        ):
            params["source_format"] = first_filename.rsplit(".", 1)[-1].lower()
        if operation == "url_to_pdf" and not input_blobs:
            # Worker expects at least one blob slot; supply benign UTF-8 URL placeholder marker
            input_blobs = [str(params.get("url") or "").encode("utf-8") or b"about:blank"]

        worker_res = await self._dispatcher.run_task(
            WorkerTaskRequest(
                operation=spec.worker_operation,
                input_blobs=input_blobs,
                parameters=params,
                max_upload_bytes=self._settings.max_upload_bytes,
                max_pdf_pages=self._settings.max_pdf_pages,
                max_merge_files=self._settings.max_merge_files,
                timeout_seconds=self._settings.processing_timeout_seconds,
            )
        )
        if worker_res.status != "ok":
            code = worker_res.error_code or "PROCESSING_FAILED"
            msg = worker_res.error_message or "PDF processing operation failed."
            if worker_res.error_status_code == 400:
                raise BadRequestError(msg, code=code)
            if worker_res.error_status_code == 413:
                raise PayloadTooLargeError(msg, code=code)
            if worker_res.error_status_code == 503:
                raise ServiceUnavailableError(msg, code=code)
            raise UnprocessableDocumentError(msg, code=code)

        if spec.analysis_only:
            return PublicExecutionResult(
                analysis_only=True,
                operation=operation,
                duration_ms=worker_res.duration_ms,
                inspection=worker_res.inspection,
                artifact=None,
            )

        if not worker_res.artifacts:
            raise UnprocessableDocumentError(
                "Worker completed without producing an output artifact.",
                code="PROCESSING_OUTPUT_MISSING",
            )
        return PublicExecutionResult(
            analysis_only=False,
            operation=operation,
            duration_ms=worker_res.duration_ms,
            inspection=worker_res.inspection,
            artifact=worker_res.artifacts[0],
        )
