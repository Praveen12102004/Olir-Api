"""HTTP endpoints for public sponsor/business lead submission and admin inbox."""

import uuid

from fastapi import APIRouter, Query, Request, status

from app.api.dependencies import AppSettings, DbSession
from app.core.exceptions import ForbiddenError, ServiceUnavailableError
from app.modules.administration.service import AdministrationService
from app.modules.auth.dependencies import (
    AdminCsrfAuth,
    AdminCurrentAuth,
    extract_safe_client_ip,
)
from app.modules.leads.schemas import (
    AdminLeadListResponse,
    CreateLeadRequest,
    LeadItemResponse,
    LeadStatus,
    UpdateLeadRequest,
)
from app.modules.leads.service import LeadService

router = APIRouter(tags=["Leads"])


@router.post(
    "/leads",
    response_model=LeadItemResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a public sponsor, enterprise, workspace, or update lead inquiry",
)
async def submit_public_lead(
    request: Request,
    payload: CreateLeadRequest,
    db_session: DbSession,
    settings: AppSettings,
) -> LeadItemResponse:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    if not await AdministrationService.is_control_enabled(db_session, "public_leads_enabled"):
        raise ServiceUnavailableError(
            "Lead intake is temporarily paused by platform administrators.",
            code="LEADS_DISABLED",
        )

    return await LeadService().submit_lead(
        db_session,
        payload=payload,
        pepper=settings.password_pepper.get_secret_value(),
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "/admin/leads",
    response_model=AdminLeadListResponse,
    summary="Admin: inspect collected business, sponsor, and newsletter leads",
)
async def admin_list_leads(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
    status_filter: LeadStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AdminLeadListResponse:
    return await LeadService().list_leads_for_admin(
        db_session,
        status_filter=status_filter,
        limit=limit,
        offset=offset,
    )


@router.patch(
    "/admin/leads/{lead_id}",
    response_model=LeadItemResponse,
    summary="Admin: update lead pipeline status or estimated deal value",
)
async def admin_update_lead(
    lead_id: uuid.UUID,
    request: Request,
    payload: UpdateLeadRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> LeadItemResponse:
    return await LeadService().update_lead(
        db_session,
        lead_id=lead_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
