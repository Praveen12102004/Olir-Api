"""HTTP endpoints for platform config, admin telemetry, controls, features, users, and revenue."""

import uuid

from fastapi import APIRouter, Query, Request, Response, status

from app.api.dependencies import AppSettings, DbSession
from app.core.cache import public_response_cache
from app.modules.administration.schemas import (
    AdminPlatformOverviewResponse,
    AdminRevenueOverviewResponse,
    AdminUserControlItem,
    AdminUserListResponse,
    CreatePlatformFeatureRequest,
    CreateRevenueEntryRequest,
    PlatformControlResponse,
    PlatformFeatureResponse,
    PublicPlatformConfigResponse,
    RevenueEntryResponse,
    UpdateAdminUserControlRequest,
    UpdatePlatformControlRequest,
    UpdatePlatformFeatureRequest,
    UpdateRevenueEntryRequest,
)
from app.modules.administration.service import AdministrationService
from app.modules.auth.dependencies import (
    AdminCsrfAuth,
    AdminCurrentAuth,
    extract_safe_client_ip,
)
from app.shared.responses import MessageResponse

router = APIRouter(tags=["Administration"])


@router.get(
    "/platform/config",
    response_model=PublicPlatformConfigResponse,
    summary="Fetch public platform flags, ad maintenance states, and dynamic tools",
)
async def get_public_platform_config(
    response: Response,
    db_session: DbSession,
    settings: AppSettings,
) -> PublicPlatformConfigResponse:
    ttl = settings.public_read_cache_ttl_seconds
    cached = public_response_cache.get("platform:config") if ttl > 0 else None
    if isinstance(cached, PublicPlatformConfigResponse):
        response.headers["Cache-Control"] = f"public, max-age={ttl}, stale-while-revalidate=60"
        return cached
    data = await AdministrationService().get_public_config(db_session)
    if ttl > 0:
        public_response_cache.set("platform:config", data, ttl_seconds=ttl)
        response.headers["Cache-Control"] = f"public, max-age={ttl}, stale-while-revalidate=60"
    return data


@router.get(
    "/admin/overview",
    response_model=AdminPlatformOverviewResponse,
    summary="Admin: fetch non-PII platform overview including leads, revenue, and telemetry",
)
async def get_admin_overview(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
) -> AdminPlatformOverviewResponse:
    return await AdministrationService().get_overview(db_session)


@router.get(
    "/admin/controls/settings",
    response_model=PlatformControlResponse,
    summary="Admin: inspect global platform controls and ad maintenance toggles",
)
async def admin_get_controls(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
) -> PlatformControlResponse:
    return await AdministrationService().get_controls(db_session)


@router.patch(
    "/admin/controls/settings",
    response_model=PlatformControlResponse,
    summary="Admin: update platform maintenance, feature switches, and ad slot controls",
)
async def admin_update_controls(
    request: Request,
    payload: UpdatePlatformControlRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> PlatformControlResponse:
    res = await AdministrationService().update_controls(
        db_session,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.clear()
    return res


@router.get(
    "/admin/controls/features",
    response_model=list[PlatformFeatureResponse],
    summary="Admin: list all custom & dynamic feature flags",
)
async def admin_list_features(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
) -> list[PlatformFeatureResponse]:
    return await AdministrationService().list_features(db_session)


@router.post(
    "/admin/controls/features",
    response_model=PlatformFeatureResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Admin: add a new platform feature or dynamic tool entry",
)
async def admin_create_feature(
    request: Request,
    payload: CreatePlatformFeatureRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> PlatformFeatureResponse:
    res = await AdministrationService().create_feature(
        db_session,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("platform:")
    return res


@router.patch(
    "/admin/controls/features/{feature_id}",
    response_model=PlatformFeatureResponse,
    summary="Admin: update feature lifecycle status, metadata, or visibility",
)
async def admin_update_feature(
    feature_id: uuid.UUID,
    request: Request,
    payload: UpdatePlatformFeatureRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> PlatformFeatureResponse:
    res = await AdministrationService().update_feature(
        db_session,
        feature_id=feature_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("platform:")
    return res


@router.delete(
    "/admin/controls/features/{feature_id}",
    response_model=MessageResponse,
    summary="Admin: remove a custom platform feature flag",
)
async def admin_delete_feature(
    feature_id: uuid.UUID,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> MessageResponse:
    await AdministrationService().delete_feature(
        db_session,
        feature_id=feature_id,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("platform:")
    return MessageResponse(message="Feature deleted.")


@router.get(
    "/admin/controls/users",
    response_model=AdminUserListResponse,
    summary="Admin: list platform accounts for status and role governance",
)
async def admin_list_users(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AdminUserListResponse:
    return await AdministrationService().list_users(
        db_session,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.patch(
    "/admin/controls/users/{user_id}",
    response_model=AdminUserControlItem,
    summary="Admin: update user status (active/suspended) or role (user/admin)",
)
async def admin_update_user_control(
    user_id: uuid.UUID,
    request: Request,
    payload: UpdateAdminUserControlRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> AdminUserControlItem:
    return await AdministrationService().update_user_control(
        db_session,
        actor_user_id=admin.user.id,
        target_user_id=user_id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.get(
    "/admin/revenue",
    response_model=AdminRevenueOverviewResponse,
    summary="Admin: view revenue breakdown across ad slots and sponsor/enterprise ledger",
)
async def admin_get_revenue(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
) -> AdminRevenueOverviewResponse:
    return await AdministrationService().get_revenue_overview(db_session)


@router.post(
    "/admin/revenue",
    response_model=RevenueEntryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Admin: record a sponsor deal, license, API, or ad settlement revenue entry",
)
async def admin_create_revenue_entry(
    request: Request,
    payload: CreateRevenueEntryRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> RevenueEntryResponse:
    return await AdministrationService().create_revenue_entry(
        db_session,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )


@router.patch(
    "/admin/revenue/{entry_id}",
    response_model=RevenueEntryResponse,
    summary="Admin: update revenue entry settlement status or amount",
)
async def admin_update_revenue_entry(
    entry_id: uuid.UUID,
    request: Request,
    payload: UpdateRevenueEntryRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> RevenueEntryResponse:
    return await AdministrationService().update_revenue_entry(
        db_session,
        entry_id=entry_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )


@router.delete(
    "/admin/revenue/{entry_id}",
    response_model=MessageResponse,
    summary="Admin: remove an erroneous revenue ledger entry",
)
async def admin_delete_revenue_entry(
    entry_id: uuid.UUID,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> MessageResponse:
    await AdministrationService().delete_revenue_entry(
        db_session,
        entry_id=entry_id,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    return MessageResponse(message="Revenue entry deleted.")
