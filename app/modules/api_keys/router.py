"""HTTP endpoints for B2B Partner API key applications, Admin approval, and metered execution."""

import json
import uuid
from typing import Annotated

from fastapi import APIRouter, File, Form, Header, Request, Response, UploadFile, status
from fastapi.responses import JSONResponse

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.core.exceptions import (
    ForbiddenError,
    RateLimitExceededError,
    UnauthorizedError,
)
from app.modules.api_keys.schemas import (
    AdminPartnerApiKeyListResponse,
    ApprovePartnerApiKeyPayload,
    PartnerApiKeyIssuedResponse,
    PartnerApiKeyRequestPayload,
    PartnerApiKeySummaryResponse,
)
from app.modules.api_keys.service import PartnerApiKeyService
from app.modules.auth.dependencies import (
    AdminCsrfAuth,
    AdminCurrentAuth,
    extract_safe_client_ip,
)
from app.modules.pdf_tools.service import PdfToolsService
from app.shared.validators import sanitize_display_filename

router = APIRouter(tags=["Partner API Keys"])


@router.post(
    "/partner-keys/request",
    response_model=PartnerApiKeySummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Apply for a B2B Partner API key (enters Admin Pending Approval queue)",
)
async def request_partner_api_key(
    request: Request,
    payload: PartnerApiKeyRequestPayload,
    db_session: DbSession,
    settings: AppSettings,
) -> PartnerApiKeySummaryResponse:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    return await PartnerApiKeyService().request_key(
        db_session,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "/admin/partner-keys",
    response_model=AdminPartnerApiKeyListResponse,
    summary="Admin: inspect pending, approved, and revoked Partner API key requests",
)
async def admin_list_partner_keys(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
) -> AdminPartnerApiKeyListResponse:
    return await PartnerApiKeyService().list_admin(db_session)


@router.post(
    "/admin/partner-keys/{key_id}/approve",
    response_model=PartnerApiKeyIssuedResponse,
    summary="Admin: explicitly approve Partner API key request and issue one-time secret",
)
async def admin_approve_partner_key(
    key_id: uuid.UUID,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
    settings: AppSettings,
    payload: ApprovePartnerApiKeyPayload | None = None,
) -> PartnerApiKeyIssuedResponse:
    return await PartnerApiKeyService().approve_and_issue_key(
        db_session,
        key_id=key_id,
        payload=payload,
        hmac_secret=settings.session_hmac_secret.get_secret_value(),
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/admin/partner-keys/{key_id}/revoke",
    response_model=PartnerApiKeySummaryResponse,
    summary="Admin: reject or revoke a Partner API key immediately",
)
async def admin_revoke_partner_key(
    key_id: uuid.UUID,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> PartnerApiKeySummaryResponse:
    return await PartnerApiKeyService().revoke_key(
        db_session,
        key_id=key_id,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/external/pdf/execute",
    summary="Metered B2B PDF API endpoint requiring an Admin-approved X-API-Key",
)
async def execute_partner_api_tool(
    request: Request,
    operation: Annotated[str, Form(...)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    params_json: Annotated[str, Form()] = "{}",
    files: Annotated[list[UploadFile] | None, File()] = None,
) -> Response:
    if not x_api_key or not x_api_key.strip():
        raise UnauthorizedError("X-API-Key header is required.", code="API_KEY_REQUIRED")

    key_row = await PartnerApiKeyService().authenticate_and_meter(
        db_session,
        raw_api_key=x_api_key,
        hmac_secret=settings.session_hmac_secret.get_secret_value(),
    )
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is not None and not limiter.check_allowed(
        f"partner_api:{key_row.id}",
        limit=key_row.rate_limit_per_minute,
        window_seconds=60,
    ):
        raise RateLimitExceededError("Partner API key rate limit exceeded.")

    result = await PdfToolsService(
        storage=storage,
        dispatcher=dispatcher,
        settings=settings,
    ).execute_public_stateless(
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
