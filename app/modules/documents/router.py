"""HTTP endpoints for PDF uploads, inspection, previews, thumbnails, and downloads."""

import uuid

from fastapi import APIRouter, File, Form, Query, Request, Response, UploadFile, status

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.core.constants import (
    DEFAULT_THUMBNAIL_WIDTH,
    MAX_THUMBNAIL_WIDTH,
    MIN_THUMBNAIL_WIDTH,
    PDF_MIME_TYPE,
    PNG_MIME_TYPE,
)
from app.modules.auth.dependencies import CsrfProtectedAuth, CurrentAuth, extract_safe_client_ip
from app.modules.documents.constants import DocumentAccessAction
from app.modules.documents.schemas import DocumentDetailResponse, DocumentSummaryResponse
from app.modules.documents.service import DocumentService
from app.shared.pagination import PaginatedResponse, PaginationParams
from app.shared.responses import MessageResponse

router = APIRouter(prefix="/documents", tags=["Documents"])


def _build_service(
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> DocumentService:
    return DocumentService(storage=storage, dispatcher=dispatcher, settings=settings)


@router.post(
    "/upload",
    response_model=DocumentDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload, validate, and inspect a PDF document",
)
async def upload_document(
    request: Request,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Form(...),
    file: UploadFile = File(...),
) -> DocumentDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.upload_pdf(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        upload=file,
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "",
    response_model=PaginatedResponse[DocumentSummaryResponse],
    summary="List active documents in workspace",
)
async def list_documents(
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse[DocumentSummaryResponse]:
    service = _build_service(settings, storage, dispatcher)
    return await service.list_documents(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        search=search,
        pagination=PaginationParams(limit=limit, offset=offset),
    )


@router.get(
    "/{document_id}",
    response_model=DocumentDetailResponse,
    summary="Get inspected document details and page dimensions",
)
async def get_document(
    document_id: uuid.UUID,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> DocumentDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.get_document_detail(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        document_id=document_id,
    )


@router.get(
    "/{document_id}/content",
    summary="Stream raw PDF content inline for PDF.js preview and browser editing",
)
async def get_document_content(
    request: Request,
    document_id: uuid.UUID,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> Response:
    service = _build_service(settings, storage, dispatcher)
    raw_bytes, filename = await service.read_document_bytes(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        document_id=document_id,
        access_action=DocumentAccessAction.PREVIEWED,
        ip_address=extract_safe_client_ip(request),
    )
    return Response(
        content=raw_bytes,
        media_type=PDF_MIME_TYPE,
        headers={
            "Content-Disposition": f'inline; filename="{filename}"',
            "Cache-Control": "private, no-store",
        },
    )


@router.get(
    "/{document_id}/thumbnails/{page_number}",
    summary="Fetch cached or worker-rendered PNG thumbnail for a 1-based page number",
)
async def get_document_thumbnail(
    document_id: uuid.UUID,
    page_number: int,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
    width: int = Query(
        default=DEFAULT_THUMBNAIL_WIDTH,
        ge=MIN_THUMBNAIL_WIDTH,
        le=MAX_THUMBNAIL_WIDTH,
    ),
) -> Response:
    service = _build_service(settings, storage, dispatcher)
    png_bytes = await service.get_page_thumbnail_png(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        document_id=document_id,
        page_number=page_number,
        width=width,
    )
    return Response(
        content=png_bytes,
        media_type=PNG_MIME_TYPE,
        headers={"Cache-Control": "private, max-age=3600"},
    )


@router.get(
    "/{document_id}/download",
    summary="Download verified PDF document as attachment",
)
async def download_document(
    request: Request,
    document_id: uuid.UUID,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> Response:
    service = _build_service(settings, storage, dispatcher)
    raw_bytes, filename = await service.read_document_bytes(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        document_id=document_id,
        access_action=DocumentAccessAction.DOWNLOADED,
        ip_address=extract_safe_client_ip(request),
    )
    return Response(
        content=raw_bytes,
        media_type=PDF_MIME_TYPE,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "private, no-store",
        },
    )


@router.delete(
    "/{document_id}",
    response_model=MessageResponse,
    summary="Soft-delete document record and purge stored binary artifact",
)
async def delete_document(
    request: Request,
    document_id: uuid.UUID,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> MessageResponse:
    service = _build_service(settings, storage, dispatcher)
    await service.delete_document(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        document_id=document_id,
        ip_address=extract_safe_client_ip(request),
    )
    return MessageResponse(message="Document deleted successfully.")
