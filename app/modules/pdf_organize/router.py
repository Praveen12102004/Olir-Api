"""HTTP endpoints for PDF page manipulation, merge, and split operations."""

from fastapi import APIRouter, Request, status

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.modules.auth.dependencies import CsrfProtectedAuth, extract_safe_client_ip
from app.modules.pdf_organize.schemas import (
    DeletePagesRequest,
    ExtractPagesRequest,
    MergePdfsRequest,
    ReorderPagesRequest,
    RotatePagesRequest,
    SplitPdfRequest,
)
from app.modules.pdf_organize.service import PdfOrganizeService
from app.modules.processing.schemas import ProcessingJobDetailResponse

router = APIRouter(prefix="/pdf/organize", tags=["PDF Organize"])


def _build_service(
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> PdfOrganizeService:
    return PdfOrganizeService(storage=storage, dispatcher=dispatcher, settings=settings)


@router.post(
    "/delete-pages",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Delete selected pages from a workspace PDF via isolated worker",
)
async def delete_pages(
    request: Request,
    payload: DeletePagesRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.delete_pages(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/reorder-pages",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Reorder pages of a workspace PDF via isolated worker",
)
async def reorder_pages(
    request: Request,
    payload: ReorderPagesRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.reorder_pages(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/rotate-pages",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Rotate individual or all pages of a workspace PDF via isolated worker",
)
async def rotate_pages(
    request: Request,
    payload: RotatePagesRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.rotate_pages(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/extract-pages",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Extract selected pages into a new PDF via isolated worker",
)
async def extract_pages(
    request: Request,
    payload: ExtractPagesRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.extract_pages(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/merge",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Merge multiple workspace PDFs into one combined PDF via isolated worker",
)
async def merge_pdfs(
    request: Request,
    payload: MergePdfsRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.merge_pdfs(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/split",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Split a workspace PDF into individual pages or ranges + ZIP package",
)
async def split_pdf(
    request: Request,
    payload: SplitPdfRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.split_pdf(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )
