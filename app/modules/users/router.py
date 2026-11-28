"""HTTP endpoints for user profile and user preferences."""

from fastapi import APIRouter, Request

from app.api.dependencies import DbSession
from app.modules.audit.service import AuditService
from app.modules.auth.dependencies import CsrfProtectedAuth, CurrentAuth, extract_safe_client_ip
from app.modules.users.schemas import (
    UserPreferencesResponse,
    UserPreferencesUpdateRequest,
    UserProfileUpdateRequest,
    UserPublicResponse,
)
from app.modules.users.service import UserService

router = APIRouter(prefix="/users", tags=["Users"])


def _build_user_service(request: Request) -> UserService:
    session_factory = request.app.state.db_manager.session_factory
    return UserService(audit_service=AuditService(session_factory=session_factory))


@router.get("/me", response_model=UserPublicResponse, summary="Get authenticated user profile")
async def get_my_profile(
    request: Request,
    db_session: DbSession,
    auth: CurrentAuth,
) -> UserPublicResponse:
    service = _build_user_service(request)
    return await service.get_profile(db_session, user_id=auth.user.id)


@router.patch("/me", response_model=UserPublicResponse, summary="Update authenticated user profile")
async def update_my_profile(
    payload: UserProfileUpdateRequest,
    request: Request,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
) -> UserPublicResponse:
    service = _build_user_service(request)
    return await service.update_profile(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "/me/preferences",
    response_model=UserPreferencesResponse,
    summary="Get authenticated user preferences",
)
async def get_my_preferences(
    request: Request,
    db_session: DbSession,
    auth: CurrentAuth,
) -> UserPreferencesResponse:
    service = _build_user_service(request)
    return await service.get_preferences(db_session, user_id=auth.user.id)


@router.put(
    "/me/preferences",
    response_model=UserPreferencesResponse,
    summary="Replace authenticated user preferences",
)
async def update_my_preferences(
    payload: UserPreferencesUpdateRequest,
    request: Request,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
) -> UserPreferencesResponse:
    service = _build_user_service(request)
    return await service.update_preferences(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )
