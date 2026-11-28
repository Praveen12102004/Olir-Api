"""HTTP endpoints for Phase A/B/C workspace tools & stateless public isolated worker execution."""

import json
from typing import Annotated

from fastapi import APIRouter, File, Form, Request, Response, UploadFile, status
from fastapi.responses import JSONResponse

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.core.exceptions import ForbiddenError, ServiceUnavailableError
from app.modules.administration.service import AdministrationService
from app.modules.auth.dependencies import CsrfProtectedAuth, extract_safe_client_ip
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
from app.modules.pdf_tools.service import PdfToolsService
from app.modules.processing.schemas import ProcessingJobDetailResponse
from app.shared.validators import sanitize_display_filename

router = APIRouter(prefix="/pdf", tags=["PDF Tools"])


def _build_service(
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> PdfToolsService:
    return PdfToolsService(storage=storage, dispatcher=dispatcher, settings=settings)


@router.post(
    "/security/protect",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Encrypt a workspace PDF with AES-256 passwords",
)
async def protect_pdf(
    request: Request,
    payload: ProtectPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).protect_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/security/unlock",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Unlock an encrypted workspace PDF using the user password",
)
async def unlock_pdf(
    request: Request,
    payload: UnlockPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).unlock_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/security/sanitize",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Strip active JavaScript, Launch actions, and metadata",
)
async def sanitize_pdf(
    request: Request,
    payload: SanitizePdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).sanitize_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/security/pii-scan",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan document for Emails, Phones, Luhn Cards, Govt IDs, URLs, and metadata keys",
)
async def pii_scan(
    request: Request,
    payload: InspectDocumentAnalysisRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).run_analysis_job(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        tool_key="pii_shield",
        worker_operation="inspect_pii",
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/security/redact",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Destructively redact matching text terms, boxes, and metadata",
)
async def redact_pdf(
    request: Request,
    payload: RedactPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).redact_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/optimize/compress",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Compress a workspace PDF while reporting byte reduction metrics",
)
async def compress_pdf(
    request: Request,
    payload: CompressPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).compress_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/optimize/repair",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Repair damaged PDF XRef tables and salvage pages",
)
async def repair_pdf(
    request: Request,
    payload: RepairPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).repair_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/convert/from-pdf",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Convert a workspace PDF to DOCX, XLSX, PPTX, HTML, Markdown, CSV, JSON or PDF/A",
)
async def convert_from_pdf(
    request: Request,
    payload: ConvertFromPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).convert_from_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/compare",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Compare two workspace PDFs for text and visual differences",
)
async def compare_pdfs(
    request: Request,
    payload: ComparePdfsRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).compare_pdfs(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/ocr",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run Tesseract OCR to build a searchable workspace PDF",
)
async def ocr_pdf(
    request: Request,
    payload: OcrPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).ocr_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/forms/inspect",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Inspect interactive AcroForm fields inside a workspace PDF",
)
async def inspect_forms(
    request: Request,
    payload: InspectDocumentAnalysisRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).run_analysis_job(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        tool_key="pdf_forms",
        worker_operation="inspect_forms",
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/forms/fill",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Populate AcroForm field values in a workspace PDF",
)
async def fill_forms(
    request: Request,
    payload: FillFormsRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).fill_forms(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/sign/simple",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Stamp visual e-signature box and append SHA-256 completion certificate",
)
async def sign_simple(
    request: Request,
    payload: SignPdfSimpleRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).sign_pdf_simple(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/qa/inspect",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run PDF Health Score, threat flag, DPI, and link safety inspection",
)
async def qa_inspect(
    request: Request,
    payload: InspectDocumentAnalysisRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).run_analysis_job(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        tool_key="pdf_qa",
        worker_operation="inspect_pdf_health",
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/qa/auto-fix",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="1-click repair, sanitize, normalize page dimensions, and compress PDF",
)
async def qa_auto_fix(
    request: Request,
    payload: AutoFixQaRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).auto_fix_pdf_health(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/intelligence/summarize",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Extract deterministic key summary sentences, entities, emails, links, and amounts",
)
async def extract_intelligence(
    request: Request,
    payload: InspectDocumentAnalysisRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).run_analysis_job(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        tool_key="extract_intelligence",
        worker_operation="extract_intelligence",
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/public/execute",
    summary="Execute stateless isolated-worker PDF/Office tool without persisting files",
)
async def execute_public_stateless_tool(
    request: Request,
    operation: Annotated[str, Form(...)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    params_json: Annotated[str, Form()] = "{}",
    files: Annotated[list[UploadFile] | None, File()] = None,
) -> Response:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    if not await AdministrationService.is_control_enabled(db_session, "public_uploads_enabled"):
        raise ServiceUnavailableError(
            "Public worker file processing is temporarily paused by administrators.",
            code="PUBLIC_UPLOADS_DISABLED",
        )

    result = await _build_service(settings, storage, dispatcher).execute_public_stateless(
        operation=operation,
        params_json=params_json,
        uploads=list(files or []),
    )
    if result.analysis_only or result.artifact is None:
        return JSONResponse(
            content={
                "operation": result.operation,
                "duration_ms": result.duration_ms,
                "inspection": result.inspection or {},
            },
            headers={"Cache-Control": "no-store"},
        )

    art = result.artifact
    safe_name = sanitize_display_filename(art.filename, default_ext="")
    summary_header = json.dumps(
        {
            "operation": result.operation,
            "duration_ms": result.duration_ms,
            "filename": safe_name,
            "mime_type": art.mime_type,
            "byte_size": len(art.data),
            "page_count": art.page_count,
            "details": result.inspection or {},
        },
        ensure_ascii=True,
    )
    return Response(
        content=art.data,
        media_type=art.mime_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "Cache-Control": "no-store",
            "X-PDFOLIR-Result": summary_header,
        },
    )
