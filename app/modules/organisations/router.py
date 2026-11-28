"""HTTP endpoints for multi-tenant workspaces and memberships."""

import uuid

from fastapi import APIRouter, Query

from app.api.dependencies import DbSession
from app.modules.auth.dependencies import CurrentAuth
from app.modules.organisations.schemas import (
    OrganisationDetailResponse,
    OrganisationSummaryResponse,
)
from app.modules.organisations.service import OrganisationService
from app.shared.pagination import PaginatedResponse, PaginationParams

router = APIRouter(prefix="/organisations", tags=["Organisations"])


@router.get(
    "",
    response_model=PaginatedResponse[OrganisationSummaryResponse],
    summary="List organisations for authenticated user",
)
async def list_organisations(
    db_session: DbSession,
    auth: CurrentAuth,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse[OrganisationSummaryResponse]:
    service = OrganisationService()
    return await service.list_user_organisations(
        db_session,
        user_id=auth.user.id,
        pagination=PaginationParams(limit=limit, offset=offset),
    )


@router.get(
    "/{organisation_id}",
    response_model=OrganisationDetailResponse,
    summary="Get details for an organisation where user is an active member",
)
async def get_organisation(
    organisation_id: uuid.UUID,
    db_session: DbSession,
    auth: CurrentAuth,
) -> OrganisationDetailResponse:
    service = OrganisationService()
    return await service.get_user_organisation(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
    )
