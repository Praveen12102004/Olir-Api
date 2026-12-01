"""HTTP endpoints for sponsor approval requests, rotating AdSlot loop, and admin maintenance."""

import uuid

from fastapi import APIRouter, Query, Request, Response, status

from app.api.dependencies import AppSettings, DbSession
from app.core.cache import public_response_cache
from app.core.exceptions import ForbiddenError
from app.modules.advertising.schemas import (
    AdminAdsOverviewResponse,
    AdminCampaignSummaryResponse,
    AdvertiserResponse,
    CreateAdvertiserRequest,
    CreateCampaignRequest,
    PlacementStage,
    PublicAdSlotResponse,
    RecordAdClickRequest,
    RecordAdImpressionRequest,
    RejectCampaignRequest,
    SponsorBookingRequest,
    SponsorBookingResponse,
    UpdateAdvertiserRequest,
    UpdateCampaignStatusRequest,
)
from app.modules.advertising.service import AdvertisingService
from app.modules.auth.dependencies import (
    AdminCsrfAuth,
    AdminCurrentAuth,
    extract_safe_client_ip,
)
from app.shared.responses import MessageResponse

router = APIRouter(tags=["Advertising"])


@router.get(
    "/ads/slot/{placement}",
    response_model=PublicAdSlotResponse,
    summary="Fetch rotated approved sponsor creative loop for a UI lifecycle stage",
)
async def get_public_ad_slot(
    placement: PlacementStage,
    response: Response,
    db_session: DbSession,
    settings: AppSettings,
    surface_path: str = Query(default="/", max_length=128),
) -> PublicAdSlotResponse:
    ttl = min(10, settings.public_read_cache_ttl_seconds)
    cache_key = f"ads:{placement}:{surface_path}"
    cached = public_response_cache.get(cache_key) if ttl > 0 else None
    if isinstance(cached, PublicAdSlotResponse):
        response.headers["Cache-Control"] = f"public, max-age={ttl}, stale-while-revalidate=30"
        return cached
    data = await AdvertisingService().get_slot_creative(
        db_session,
        placement=placement,
        surface_path=surface_path,
    )
    if ttl > 0:
        public_response_cache.set(cache_key, data, ttl_seconds=ttl)
        response.headers["Cache-Control"] = f"public, max-age={ttl}, stale-while-revalidate=30"
    return data


@router.post(
    "/ads/sponsor-requests",
    response_model=SponsorBookingResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit sponsor creative request into Admin Pending Approval queue",
)
async def submit_sponsor_request(
    request: Request,
    payload: SponsorBookingRequest,
    db_session: DbSession,
    settings: AppSettings,
) -> SponsorBookingResponse:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    return await AdvertisingService().submit_sponsor_booking_for_approval(
        db_session,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/ads/impressions",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record anonymous sponsor rotation impression in multi-company ad loop",
)
async def record_public_ad_impression(
    request: Request,
    payload: RecordAdImpressionRequest,
    db_session: DbSession,
    settings: AppSettings,
) -> MessageResponse:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    await AdvertisingService().record_impression_event(db_session, payload=payload)
    return MessageResponse(message="Ad impression recorded.")


@router.post(
    "/ads/clicks",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record anonymous sponsor creative click event",
)
async def record_public_ad_click(
    request: Request,
    payload: RecordAdClickRequest,
    db_session: DbSession,
    settings: AppSettings,
) -> MessageResponse:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        raise ForbiddenError("Origin is not permitted.", code="ORIGIN_MISMATCH")

    await AdvertisingService().record_click(db_session, payload=payload)
    return MessageResponse(message="Ad click recorded.")


@router.get(
    "/admin/ads/overview",
    response_model=AdminAdsOverviewResponse,
    summary="Admin: view sponsors, pending approvals, loop settings, and telemetry",
)
async def admin_ads_overview(
    _admin: AdminCurrentAuth,
    db_session: DbSession,
) -> AdminAdsOverviewResponse:
    return await AdvertisingService().get_admin_overview(db_session)


@router.post(
    "/admin/ads/advertisers",
    response_model=AdvertiserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Admin: create sponsor organization",
)
async def admin_create_advertiser(
    payload: CreateAdvertiserRequest,
    _admin: AdminCsrfAuth,
    db_session: DbSession,
) -> AdvertiserResponse:
    return await AdvertisingService().create_advertiser(db_session, payload=payload)


@router.patch(
    "/admin/ads/advertisers/{advertiser_id}",
    response_model=AdvertiserResponse,
    summary="Admin: pause, archive, or update sponsor organization",
)
async def admin_update_advertiser(
    advertiser_id: uuid.UUID,
    request: Request,
    payload: UpdateAdvertiserRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> AdvertiserResponse:
    return await AdvertisingService().update_advertiser(
        db_session,
        advertiser_id=advertiser_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/admin/ads/campaigns",
    response_model=AdminCampaignSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Admin: create sponsor campaign (optionally queued for pending approval)",
)
async def admin_create_campaign(
    request: Request,
    payload: CreateCampaignRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> AdminCampaignSummaryResponse:
    res = await AdvertisingService().create_campaign(
        db_session,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("ads:")
    return res


@router.post(
    "/admin/ads/campaigns/{campaign_id}/approve",
    response_model=AdminCampaignSummaryResponse,
    summary="Admin: explicitly approve a pending campaign to enter the live Ad Loop",
)
async def admin_approve_campaign(
    campaign_id: uuid.UUID,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> AdminCampaignSummaryResponse:
    res = await AdvertisingService().approve_campaign(
        db_session,
        campaign_id=campaign_id,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("ads:")
    return res


@router.post(
    "/admin/ads/campaigns/{campaign_id}/reject",
    response_model=MessageResponse,
    summary="Admin: reject a pending sponsor campaign with reason",
)
async def admin_reject_campaign(
    campaign_id: uuid.UUID,
    request: Request,
    payload: RejectCampaignRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> MessageResponse:
    await AdvertisingService().reject_campaign(
        db_session,
        campaign_id=campaign_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("ads:")
    return MessageResponse(message="Campaign rejected.")


@router.patch(
    "/admin/ads/campaigns/{campaign_id}",
    response_model=MessageResponse,
    summary="Admin: update sponsor campaign status, copy, placement, or revenue pricing",
)
async def admin_update_campaign(
    campaign_id: uuid.UUID,
    request: Request,
    payload: UpdateCampaignStatusRequest,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> MessageResponse:
    await AdvertisingService().update_campaign_status(
        db_session,
        campaign_id=campaign_id,
        payload=payload,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("ads:")
    return MessageResponse(message="Campaign updated.")


@router.delete(
    "/admin/ads/campaigns/{campaign_id}",
    response_model=MessageResponse,
    summary="Admin: delete a sponsor campaign and its creative",
)
async def admin_delete_campaign(
    campaign_id: uuid.UUID,
    request: Request,
    admin: AdminCsrfAuth,
    db_session: DbSession,
) -> MessageResponse:
    await AdvertisingService().delete_campaign(
        db_session,
        campaign_id=campaign_id,
        admin_user_id=admin.user.id,
        ip_address=extract_safe_client_ip(request),
    )
    public_response_cache.invalidate_prefix("ads:")
    return MessageResponse(message="Campaign removed.")
