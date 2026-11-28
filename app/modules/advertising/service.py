"""Service layer for approval-gated sponsors, continuous multi-company ad loop & telemetry."""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ForbiddenError, NotFoundError
from app.modules.advertising.models import AdCampaign
from app.modules.advertising.repository import AdvertisingRepository
from app.modules.advertising.schemas import (
    AdminAdsOverviewResponse,
    AdminCampaignSummaryResponse,
    AdvertiserResponse,
    CreateAdvertiserRequest,
    CreateCampaignRequest,
    PlacementStage,
    PublicAdCreativeResponse,
    PublicAdSlotResponse,
    RecordAdClickRequest,
    RecordAdImpressionRequest,
    RejectCampaignRequest,
    SponsorBookingRequest,
    SponsorBookingResponse,
    UpdateAdvertiserRequest,
    UpdateCampaignStatusRequest,
)
from app.modules.audit.constants import (
    AUDIT_ACTION_AD_CAMPAIGN_APPROVED,
    AUDIT_ACTION_AD_CAMPAIGN_CREATED,
    AUDIT_ACTION_AD_CAMPAIGN_REJECTED,
    AUDIT_ACTION_AD_CAMPAIGN_UPDATED,
    AUDIT_ACTION_SPONSOR_REQUEST_SUBMITTED,
)
from app.modules.audit.service import AuditService
from app.shared.utilities.datetime_utils import utc_now

_PLACEMENT_OFFSETS: dict[str, int] = {
    "starting": 0,
    "processing": 1,
    "download": 2,
}


def _estimate_revenue_cents(campaign: AdCampaign, impressions: int, clicks: int) -> int:
    raw = (
        round((impressions * campaign.cpm_cents) / 1000)
        + (clicks * campaign.cpc_cents)
        + campaign.flat_fee_cents
    )
    if campaign.budget_cents is not None:
        return min(campaign.budget_cents, raw)
    return raw


def _is_within_budget(campaign: AdCampaign, impressions: int, clicks: int) -> bool:
    if campaign.budget_cents is None:
        return True
    if campaign.cpm_cents == 0 and campaign.cpc_cents == 0:
        return True
    metered_cents = round((impressions * campaign.cpm_cents) / 1000) + (clicks * campaign.cpc_cents)
    return (metered_cents + campaign.flat_fee_cents) <= campaign.budget_cents


def _compute_ctr(impressions: int, clicks: int) -> float:
    if impressions <= 0:
        return 0.0
    return round((clicks / impressions) * 100, 2)


class AdvertisingService:
    """Delivers multi-company looping ad slots only after explicit Admin approval."""

    def __init__(self) -> None:
        self._audit = AuditService()

    async def get_slot_creative(
        self,
        session: AsyncSession,
        *,
        placement: PlacementStage,
        surface_path: str = "/",
    ) -> PublicAdSlotResponse:
        repo = AdvertisingRepository(session)
        flags, interval_sec = await repo.get_slot_maintenance_flags()
        if not flags["ads_global_enabled"] or not flags.get(placement, True):
            return PublicAdSlotResponse(
                placement=placement,
                active_creative=None,
                loop_creatives=[],
                rotation_interval_seconds=interval_sec,
                total_active_in_slot=0,
                ads_enabled=False,
                maintenance_mode=True,
            )

        candidates = await repo.list_approved_active_creatives(placement=placement, now=utc_now())
        eligible = [
            (adv, camp, cr)
            for adv, camp, cr, imp_c, clk_c in candidates
            if _is_within_budget(camp, imp_c, clk_c)
        ]
        if not eligible:
            return PublicAdSlotResponse(
                placement=placement,
                active_creative=None,
                loop_creatives=[],
                rotation_interval_seconds=interval_sec,
                total_active_in_slot=0,
                ads_enabled=True,
                maintenance_mode=False,
            )

        offset = _PLACEMENT_OFFSETS.get(placement, 0) % len(eligible)
        rotated = eligible[offset:] + eligible[:offset]

        loop_dtos = [
            PublicAdCreativeResponse(
                campaign_id=camp.id,
                creative_id=cr.id,
                advertiser_name=adv.name,
                placement=placement,
                headline=cr.headline,
                body_text=cr.body_text,
                cta_label=cr.cta_label,
                target_url=cr.target_url,
                badge_text=cr.badge_text,
            )
            for adv, camp, cr in rotated
        ]

        lead_adv, lead_camp, lead_cr = rotated[0]
        safe_surface = (surface_path.strip() or "/").split("?", 1)[0][:128]
        if not safe_surface.startswith("/"):
            safe_surface = "/"
        await repo.record_impression(
            campaign_id=lead_camp.id,
            creative_id=lead_cr.id,
            placement=placement,
            surface_path=safe_surface,
        )
        await session.commit()

        return PublicAdSlotResponse(
            placement=placement,
            active_creative=loop_dtos[0],
            loop_creatives=loop_dtos,
            rotation_interval_seconds=interval_sec,
            total_active_in_slot=len(loop_dtos),
            ads_enabled=True,
            maintenance_mode=False,
        )

    async def record_click(
        self,
        session: AsyncSession,
        *,
        payload: RecordAdClickRequest,
    ) -> None:
        repo = AdvertisingRepository(session)
        creative = await repo.get_creative_for_campaign(
            campaign_id=payload.campaign_id,
            creative_id=payload.creative_id,
        )
        if creative is None:
            raise NotFoundError("Sponsor creative not found.", code="AD_CREATIVE_NOT_FOUND")
        await repo.record_click(
            campaign_id=payload.campaign_id,
            creative_id=payload.creative_id,
            placement=payload.placement,
            surface_path=payload.surface_path,
        )
        await session.commit()

    async def record_impression_event(
        self,
        session: AsyncSession,
        *,
        payload: RecordAdImpressionRequest,
    ) -> None:
        repo = AdvertisingRepository(session)
        creative = await repo.get_creative_for_campaign(
            campaign_id=payload.campaign_id,
            creative_id=payload.creative_id,
        )
        if creative is None:
            raise NotFoundError("Sponsor creative not found.", code="AD_CREATIVE_NOT_FOUND")
        await repo.record_impression(
            campaign_id=payload.campaign_id,
            creative_id=payload.creative_id,
            placement=payload.placement,
            surface_path=payload.surface_path,
        )
        await session.commit()

    async def submit_sponsor_booking_for_approval(
        self,
        session: AsyncSession,
        *,
        payload: SponsorBookingRequest,
        ip_address: str | None = None,
    ) -> SponsorBookingResponse:
        """Queue public sponsor request until explicitly approved by Admin."""
        repo = AdvertisingRepository(session)
        advertiser = await repo.create_advertiser(
            name=payload.company_name.strip(),
            contact_email=payload.contact_email.strip().lower(),
            website_url=str(payload.website_url) if payload.website_url else None,
            status="pending_approval",
        )
        placements: list[PlacementStage] = (
            ["starting", "processing", "download"]
            if payload.placement_scope == "all_stages"
            else [payload.placement_scope]
        )
        campaign_ids: list[uuid.UUID] = []
        for idx, stage in enumerate(placements):
            camp, _cr = await repo.create_campaign_with_creative(
                advertiser_id=advertiser.id,
                title=f"{payload.company_name.strip()} ({stage})",
                placement=stage,
                priority=10 + idx,
                headline=payload.headline.strip(),
                body_text=payload.body_text.strip(),
                cta_label=payload.cta_label.strip(),
                target_url=str(payload.target_url),
                badge_text=payload.badge_text.strip(),
                cpm_cents=payload.proposed_cpm_cents,
                cpc_cents=payload.proposed_cpc_cents,
                flat_fee_cents=payload.proposed_flat_fee_cents,
                budget_cents=payload.proposed_budget_cents,
                status="pending_approval",
                approval_status="pending",
            )
            campaign_ids.append(camp.id)

        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_SPONSOR_REQUEST_SUBMITTED,
            resource_type="advertiser",
            resource_id=advertiser.id,
            ip_address=ip_address,
            metadata={"placement_scope": payload.placement_scope, "campaigns": len(campaign_ids)},
        )
        await session.commit()
        return SponsorBookingResponse(
            advertiser_id=advertiser.id,
            campaign_ids=campaign_ids,
            approval_status="pending",
            message=(
                "Sponsorship request received and queued for PDFOLIR Admin approval. "
                "Your ad will enter the live multi-company rotation loop once approved."
            ),
        )

    async def create_advertiser(
        self,
        session: AsyncSession,
        *,
        payload: CreateAdvertiserRequest,
    ) -> AdvertiserResponse:
        repo = AdvertisingRepository(session)
        row = await repo.create_advertiser(
            name=payload.name.strip(),
            contact_email=payload.contact_email.strip() if payload.contact_email else None,
            website_url=str(payload.website_url) if payload.website_url else None,
            status="pending_approval" if payload.require_approval else "active",
        )
        await session.commit()
        await session.refresh(row)
        return AdvertiserResponse.model_validate(row)

    async def update_advertiser(
        self,
        session: AsyncSession,
        *,
        advertiser_id: uuid.UUID,
        payload: UpdateAdvertiserRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> AdvertiserResponse:
        repo = AdvertisingRepository(session)
        row = await repo.get_advertiser(advertiser_id)
        if row is None:
            raise NotFoundError("Advertiser not found.", code="ADVERTISER_NOT_FOUND")
        if payload.status is not None:
            row.status = payload.status
        if payload.name is not None:
            row.name = payload.name.strip()
        if payload.contact_email is not None:
            row.contact_email = payload.contact_email.strip() or None
        if payload.website_url is not None:
            row.website_url = str(payload.website_url)
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_AD_CAMPAIGN_UPDATED,
            resource_type="advertiser",
            actor_user_id=admin_user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"status": row.status},
        )
        await session.commit()
        await session.refresh(row)
        return AdvertiserResponse.model_validate(row)

    async def create_campaign(
        self,
        session: AsyncSession,
        *,
        payload: CreateCampaignRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> AdminCampaignSummaryResponse:
        repo = AdvertisingRepository(session)
        advertiser = await repo.get_advertiser(payload.advertiser_id)
        if advertiser is None:
            raise NotFoundError("Advertiser not found.", code="ADVERTISER_NOT_FOUND")
        needs_approval = payload.require_approval
        campaign, creative = await repo.create_campaign_with_creative(
            advertiser_id=advertiser.id,
            title=payload.title.strip(),
            placement=payload.placement,
            priority=payload.priority,
            headline=payload.headline.strip(),
            body_text=payload.body_text.strip(),
            cta_label=payload.cta_label.strip(),
            target_url=str(payload.target_url),
            badge_text=payload.badge_text.strip(),
            cpm_cents=payload.cpm_cents,
            cpc_cents=payload.cpc_cents,
            flat_fee_cents=payload.flat_fee_cents,
            budget_cents=payload.budget_cents,
            status="pending_approval" if needs_approval else "active",
            approval_status="pending" if needs_approval else "approved",
            reviewed_by_actor_id=None if needs_approval else admin_user_id,
            reviewed_at=None if needs_approval else utc_now(),
        )
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_AD_CAMPAIGN_CREATED,
            resource_type="ad_campaign",
            actor_user_id=admin_user_id,
            resource_id=campaign.id,
            ip_address=ip_address,
            metadata={
                "placement": payload.placement,
                "advertiser_id": str(advertiser.id),
                "approval_status": campaign.approval_status,
            },
        )
        await session.commit()
        return AdminCampaignSummaryResponse(
            id=campaign.id,
            advertiser_id=advertiser.id,
            advertiser_name=advertiser.name,
            title=campaign.title,
            placement=campaign.placement,
            status=campaign.status,
            approval_status=campaign.approval_status,
            rejection_reason=campaign.rejection_reason,
            reviewed_at=campaign.reviewed_at,
            priority=campaign.priority,
            headline=creative.headline,
            body_text=creative.body_text,
            cta_label=creative.cta_label,
            badge_text=creative.badge_text,
            target_url=creative.target_url,
            cpm_cents=campaign.cpm_cents,
            cpc_cents=campaign.cpc_cents,
            flat_fee_cents=campaign.flat_fee_cents,
            budget_cents=campaign.budget_cents,
            impressions=0,
            clicks=0,
            ctr_percent=0.0,
            estimated_revenue_cents=campaign.flat_fee_cents,
            created_at=campaign.created_at,
        )

    async def approve_campaign(
        self,
        session: AsyncSession,
        *,
        campaign_id: uuid.UUID,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> AdminCampaignSummaryResponse:
        repo = AdvertisingRepository(session)
        campaign = await repo.get_campaign(campaign_id)
        if campaign is None:
            raise NotFoundError("Campaign not found.", code="AD_CAMPAIGN_NOT_FOUND")
        advertiser = await repo.get_advertiser(campaign.advertiser_id)
        if advertiser is None:
            raise NotFoundError("Advertiser not found.", code="ADVERTISER_NOT_FOUND")

        advertiser.status = "active"
        campaign.approval_status = "approved"
        campaign.status = "active"
        campaign.rejection_reason = None
        campaign.reviewed_by_actor_id = admin_user_id
        campaign.reviewed_at = utc_now()

        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_AD_CAMPAIGN_APPROVED,
            resource_type="ad_campaign",
            actor_user_id=admin_user_id,
            resource_id=campaign.id,
            ip_address=ip_address,
            metadata={"placement": campaign.placement, "advertiser_id": str(advertiser.id)},
        )
        await session.commit()
        creative = await repo.get_primary_creative(campaign.id)
        return AdminCampaignSummaryResponse(
            id=campaign.id,
            advertiser_id=advertiser.id,
            advertiser_name=advertiser.name,
            title=campaign.title,
            placement=campaign.placement,
            status=campaign.status,
            approval_status=campaign.approval_status,
            rejection_reason=campaign.rejection_reason,
            reviewed_at=campaign.reviewed_at,
            priority=campaign.priority,
            headline=creative.headline if creative else campaign.title,
            body_text=creative.body_text if creative else "",
            cta_label=creative.cta_label if creative else "Learn More",
            badge_text=creative.badge_text if creative else "SPONSORED",
            target_url=creative.target_url if creative else "https://pdfolir.local",
            cpm_cents=campaign.cpm_cents,
            cpc_cents=campaign.cpc_cents,
            flat_fee_cents=campaign.flat_fee_cents,
            budget_cents=campaign.budget_cents,
            impressions=0,
            clicks=0,
            ctr_percent=0.0,
            estimated_revenue_cents=campaign.flat_fee_cents,
            created_at=campaign.created_at,
        )

    async def reject_campaign(
        self,
        session: AsyncSession,
        *,
        campaign_id: uuid.UUID,
        payload: RejectCampaignRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        repo = AdvertisingRepository(session)
        campaign = await repo.get_campaign(campaign_id)
        if campaign is None:
            raise NotFoundError("Campaign not found.", code="AD_CAMPAIGN_NOT_FOUND")
        campaign.approval_status = "rejected"
        campaign.status = "rejected"
        campaign.rejection_reason = payload.reason.strip()
        campaign.reviewed_by_actor_id = admin_user_id
        campaign.reviewed_at = utc_now()

        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_AD_CAMPAIGN_REJECTED,
            resource_type="ad_campaign",
            actor_user_id=admin_user_id,
            resource_id=campaign.id,
            ip_address=ip_address,
            metadata={"reason": campaign.rejection_reason},
        )
        await session.commit()

    async def update_campaign_status(
        self,
        session: AsyncSession,
        *,
        campaign_id: uuid.UUID,
        payload: UpdateCampaignStatusRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        repo = AdvertisingRepository(session)
        campaign = await repo.get_campaign(campaign_id)
        if campaign is None:
            raise NotFoundError("Campaign not found.", code="AD_CAMPAIGN_NOT_FOUND")

        if payload.status == "active" and campaign.approval_status != "approved":
            raise ForbiddenError(
                "This campaign must be explicitly approved by Admin before activation.",
                code="AD_APPROVAL_REQUIRED",
            )

        if payload.status is not None:
            campaign.status = payload.status
        if payload.placement is not None:
            campaign.placement = payload.placement
        if payload.priority is not None:
            campaign.priority = payload.priority
        if payload.cpm_cents is not None:
            campaign.cpm_cents = payload.cpm_cents
        if payload.cpc_cents is not None:
            campaign.cpc_cents = payload.cpc_cents
        if payload.flat_fee_cents is not None:
            campaign.flat_fee_cents = payload.flat_fee_cents
        if payload.budget_cents is not None:
            campaign.budget_cents = payload.budget_cents

        if any(
            val is not None
            for val in (
                payload.headline,
                payload.body_text,
                payload.cta_label,
                payload.target_url,
                payload.badge_text,
            )
        ):
            creative = await repo.get_primary_creative(campaign.id)
            if creative is not None:
                if payload.headline is not None:
                    creative.headline = payload.headline.strip()
                if payload.body_text is not None:
                    creative.body_text = payload.body_text.strip()
                if payload.cta_label is not None:
                    creative.cta_label = payload.cta_label.strip()
                if payload.target_url is not None:
                    creative.target_url = str(payload.target_url)
                if payload.badge_text is not None:
                    creative.badge_text = payload.badge_text.strip()

        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_AD_CAMPAIGN_UPDATED,
            resource_type="ad_campaign",
            actor_user_id=admin_user_id,
            resource_id=campaign.id,
            ip_address=ip_address,
            metadata={"status": campaign.status, "placement": campaign.placement},
        )
        await session.commit()

    async def delete_campaign(
        self,
        session: AsyncSession,
        *,
        campaign_id: uuid.UUID,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        repo = AdvertisingRepository(session)
        campaign = await repo.get_campaign(campaign_id)
        if campaign is None:
            raise NotFoundError("Campaign not found.", code="AD_CAMPAIGN_NOT_FOUND")
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_AD_CAMPAIGN_UPDATED,
            resource_type="ad_campaign",
            actor_user_id=admin_user_id,
            resource_id=campaign.id,
            ip_address=ip_address,
            metadata={"deleted_title": campaign.title},
        )
        await repo.delete_campaign(campaign)
        await session.commit()

    async def get_admin_overview(self, session: AsyncSession) -> AdminAdsOverviewResponse:
        repo = AdvertisingRepository(session)
        advertisers = [AdvertiserResponse.model_validate(a) for a in await repo.list_advertisers()]
        raw_campaigns = await repo.list_campaign_telemetry()
        flags, interval_sec = await repo.get_slot_maintenance_flags()
        campaigns = [
            AdminCampaignSummaryResponse(
                id=camp.id,
                advertiser_id=adv.id,
                advertiser_name=adv.name,
                title=camp.title,
                placement=camp.placement,
                status=camp.status,
                approval_status=camp.approval_status,
                rejection_reason=camp.rejection_reason,
                reviewed_at=camp.reviewed_at,
                priority=camp.priority,
                headline=creative.headline if creative is not None else camp.title,
                body_text=creative.body_text if creative is not None else "",
                cta_label=creative.cta_label if creative is not None else "Learn More",
                badge_text=creative.badge_text if creative is not None else "SPONSORED",
                target_url=creative.target_url if creative is not None else "https://pdfolir.local",
                cpm_cents=camp.cpm_cents,
                cpc_cents=camp.cpc_cents,
                flat_fee_cents=camp.flat_fee_cents,
                budget_cents=camp.budget_cents,
                impressions=imp_count,
                clicks=clk_count,
                ctr_percent=_compute_ctr(imp_count, clk_count),
                estimated_revenue_cents=_estimate_revenue_cents(camp, imp_count, clk_count),
                created_at=camp.created_at,
            )
            for camp, adv, creative, imp_count, clk_count in raw_campaigns
        ]
        total_imp = sum(c.impressions for c in campaigns)
        total_clk = sum(c.clicks for c in campaigns)
        total_rev = sum(c.estimated_revenue_cents for c in campaigns)
        pending_count = sum(1 for c in campaigns if c.approval_status == "pending")
        return AdminAdsOverviewResponse(
            advertisers=advertisers,
            campaigns=campaigns,
            total_impressions=total_imp,
            total_clicks=total_clk,
            overall_ctr_percent=_compute_ctr(total_imp, total_clk),
            total_estimated_revenue_cents=total_rev,
            pending_approvals_count=pending_count,
            rotation_interval_seconds=interval_sec,
            ads_global_enabled=flags["ads_global_enabled"],
            slot_states={
                "starting": flags["starting"],
                "processing": flags["processing"],
                "download": flags["download"],
            },
        )
