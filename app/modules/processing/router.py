"""HTTP endpoints for hybrid routing, capabilities, processing jobs, and downloads."""

import uuid

from fastapi import APIRouter, Query, Request, Response, status

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.modules.auth.dependencies import CsrfProtectedAuth, CurrentAuth, extract_safe_client_ip
from app.modules.processing.schemas import (
    CapabilityListResponse,
    DownloadTokenResponse,
    ProcessingJobDetailResponse,
    ProcessingJobSummaryResponse,
    RecordBrowserJobRequest,
    RouteDecisionRequest,
    RouteDecisionResponse,
)
from app.modules.processing.service import ProcessingRouterService, ProcessingService
from app.shared.pagination import PaginatedResponse, PaginationParams

router = APIRouter(prefix="/processing", tags=["Processing"])


def _build_service(
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingService:
    return ProcessingService(storage=storage, dispatcher=dispatcher, settings=settings)


@router.post(
    "/route",
    response_model=RouteDecisionResponse,
    summary="Evaluate Hybrid Processing Router recommendation (browser vs cloud)",
)
async def route_processing_task(
    payload: RouteDecisionRequest,
    _auth: CsrfProtectedAuth,
    settings: AppSettings,
) -> RouteDecisionResponse:
    router_service = ProcessingRouterService(settings)
    return router_service.decide_route(payload)


@router.get(
    "/capabilities",
    response_model=CapabilityListResponse,
    summary="List platform PDF capabilities, execution engines, and safety limits",
)
async def list_capabilities(
    _auth: CurrentAuth,
    settings: AppSettings,
) -> CapabilityListResponse:
    router_service = ProcessingRouterService(settings)
    return router_service.list_capabilities()


@router.get(
    "/jobs",
    response_model=PaginatedResponse[ProcessingJobSummaryResponse],
    summary="List workspace processing job history",
)
async def list_jobs(
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
    status_filter: str | None = Query(default=None, alias="status"),
    tool_key: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse[ProcessingJobSummaryResponse]:
    service = _build_service(settings, storage, dispatcher)
    return await service.list_jobs(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        status_filter=status_filter,
        tool_key=tool_key,
        pagination=PaginationParams(limit=limit, offset=offset),
    )


@router.post(
    "/jobs/record-browser",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record completed client-side browser PDF operation in processing history",
)
async def record_browser_job(
    request: Request,
    payload: RecordBrowserJobRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.record_browser_job(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "/jobs/{job_id}",
    response_model=ProcessingJobDetailResponse,
    summary="Get processing job status timeline, outputs, and safe errors",
)
async def get_job_detail(
    job_id: uuid.UUID,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.get_job_detail(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        job_id=job_id,
    )


@router.post(
    "/jobs/{job_id}/cancel",
    response_model=ProcessingJobDetailResponse,
    summary="Cancel eligible active processing job",
)
async def cancel_job(
    request: Request,
    job_id: uuid.UUID,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> ProcessingJobDetailResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.cancel_job(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        job_id=job_id,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/outputs/{output_id}/download-token",
    response_model=DownloadTokenResponse,
    summary="Issue short-lived HMAC signed URL token to download a verified output",
)
async def create_download_token(
    output_id: uuid.UUID,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> DownloadTokenResponse:
    service = _build_service(settings, storage, dispatcher)
    return await service.create_download_token(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        output_id=output_id,
    )


@router.get(
    "/outputs/{output_id}/download",
    summary="Download verified generated output PDF or ZIP package",
)
async def download_output(
    output_id: uuid.UUID,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> Response:
    service = _build_service(settings, storage, dispatcher)
    data, filename, mime_type = await service.read_output_bytes(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        output_id=output_id,
    )
    return Response(
        content=data,
        media_type=mime_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "private, no-store",
        },
    )


@router.get(
    "/downloads/{token}",
    summary="Redeem short-lived signed download token with session verification",
)
async def download_by_signed_token(
    token: str,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> Response:
    service = _build_service(settings, storage, dispatcher)
    data, filename, mime_type = await service.resolve_signed_download(
        db_session,
        user_id=auth.user.id,
        token=token,
    )
    return Response(
        content=data,
        media_type=mime_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "private, no-store",
        },
    )
