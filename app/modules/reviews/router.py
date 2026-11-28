"""HTTP endpoints for public community reviews and admin review moderation."""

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
from app.modules.reviews.schemas import (
    CreateReviewRequest,
    ModerateReviewRequest,
    ReviewItemResponse,
    ReviewListResponse,
)
from app.modules.reviews.service import ReviewService

router = APIRouter(tags=["Reviews"])


@router.get(
    "/reviews",
    response_model=ReviewListResponse,
    summary="List published community tool reviews and rating average",
)
async def list_public_reviews(
    db_session: DbSession,
    limit: int = Query(default=20, ge=1, le=50),
    offset: int = Query(default=0, ge=0),
) -> ReviewListResponse:
    return await ReviewService().list_public_reviews(db_session, limit=limit, offset=offset)


@router.post(
    "/reviews",
    response_model=ReviewItemResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit an honest review for a PDFOLIR tool",
)
async def create_review(
    request: Request,
    payload: CreateReviewRequest,
    db_session: DbSession,
    settings: AppSettings,
) -> ReviewItemResponse:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    if not await AdministrationService.is_control_enabled(db_session, "public_reviews_enabled"):
        raise ServiceUnavailableError(
            "Community reviews are temporarily paused by administrators.",
            code="REVIEWS_DISABLED",
        )

    return await ReviewService().submit_review(
        db_session,
        payload=payload,
        pepper=settings.password_pepper.get_secret_value(),
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "/admin/reviews",
    response_model=ReviewListResponse,
    summary="Admin: list all reviews including hidden and flagged",
)
async def admin_list_reviews(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> ReviewListResponse:
    return await ReviewService().list_all_for_admin(db_session, limit=limit, offset=offset)


@router.patch(
    "/admin/reviews/{review_id}",
    response_model=ReviewItemResponse,
    summary="Admin: update review moderation visibility",
)
async def admin_moderate_review(
    review_id: uuid.UUID,
    payload: ModerateReviewRequest,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> ReviewItemResponse:
    return await ReviewService().moderate_review(
        db_session,
        review_id=review_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
