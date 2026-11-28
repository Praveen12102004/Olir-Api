"""Typed SQLAlchemy repository for privacy-isolated advertising & rotating ad loop."""

import uuid
from datetime import datetime

from sqlalchemy import func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.advertising.models import (
    AdCampaign,
    AdClick,
    AdCreative,
    AdImpression,
    Advertiser,
)


class AdvertisingRepository:
    """Data access layer isolated strictly to app.advertisers/campaigns/creatives/metrics."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_advertiser(
        self,
        *,
        name: str,
        contact_email: str | None,
        website_url: str | None,
        status: str = "active",
    ) -> Advertiser:
        row = Advertiser(
            name=name,
            contact_email=contact_email,
            website_url=website_url,
            status=status,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_advertiser(self, advertiser_id: uuid.UUID) -> Advertiser | None:
        row: Advertiser | None = await self._session.scalar(
            select(Advertiser).where(Advertiser.id == advertiser_id)
        )
        return row

    async def list_advertisers(self) -> list[Advertiser]:
        res = await self._session.scalars(select(Advertiser).order_by(Advertiser.created_at.desc()))
        return list(res.all())

    async def get_slot_maintenance_flags(self) -> tuple[dict[str, bool], int]:
        """Read non-PII ad maintenance toggles and rotation interval from platform_controls."""
        defaults = {
            "ads_global_enabled": True,
            "starting": True,
            "processing": True,
            "download": True,
        }
        row = (
            await self._session.execute(
                text(
                    """
                    SELECT
                        ads_global_enabled,
                        ad_slot_starting_enabled,
                        ad_slot_processing_enabled,
                        ad_slot_download_enabled,
                        ad_rotation_interval_seconds
                    FROM app.platform_controls
                    WHERE control_key = 'global'
                    LIMIT 1
                    """
                )
            )
        ).first()
        if row is None:
            return defaults, 8
        return (
            {
                "ads_global_enabled": bool(row[0]),
                "starting": bool(row[1]),
                "processing": bool(row[2]),
                "download": bool(row[3]),
            },
            max(3, min(120, int(row[4] or 8))),
        )

    async def create_campaign_with_creative(
        self,
        *,
        advertiser_id: uuid.UUID,
        title: str,
        placement: str,
        priority: int,
        headline: str,
        body_text: str,
        cta_label: str,
        target_url: str,
        badge_text: str,
        cpm_cents: int = 0,
        cpc_cents: int = 0,
        flat_fee_cents: int = 0,
        budget_cents: int | None = None,
        status: str = "active",
        approval_status: str = "approved",
        reviewed_by_actor_id: uuid.UUID | None = None,
        reviewed_at: datetime | None = None,
    ) -> tuple[AdCampaign, AdCreative]:
        campaign = AdCampaign(
            advertiser_id=advertiser_id,
            title=title,
            placement=placement,
            status=status,
            approval_status=approval_status,
            reviewed_by_actor_id=reviewed_by_actor_id,
            reviewed_at=reviewed_at,
            priority=priority,
            cpm_cents=cpm_cents,
            cpc_cents=cpc_cents,
            flat_fee_cents=flat_fee_cents,
            budget_cents=budget_cents,
        )
        self._session.add(campaign)
        await self._session.flush()

        creative = AdCreative(
            campaign_id=campaign.id,
            headline=headline,
            body_text=body_text,
            cta_label=cta_label,
            target_url=target_url,
            badge_text=badge_text,
            is_active=True,
        )
        self._session.add(creative)
        await self._session.flush()
        return campaign, creative

    async def get_primary_creative(self, campaign_id: uuid.UUID) -> AdCreative | None:
        row: AdCreative | None = await self._session.scalar(
            select(AdCreative)
            .where(AdCreative.campaign_id == campaign_id)
            .order_by(AdCreative.is_active.desc(), AdCreative.created_at.asc())
            .limit(1)
        )
        return row

    async def delete_campaign(self, campaign: AdCampaign) -> None:
        await self._session.delete(campaign)
        await self._session.flush()

    async def get_campaign(self, campaign_id: uuid.UUID) -> AdCampaign | None:
        row: AdCampaign | None = await self._session.scalar(
            select(AdCampaign).where(AdCampaign.id == campaign_id)
        )
        return row

    async def get_creative_for_campaign(
        self, *, campaign_id: uuid.UUID, creative_id: uuid.UUID
    ) -> AdCreative | None:
        row: AdCreative | None = await self._session.scalar(
            select(AdCreative).where(
                AdCreative.id == creative_id,
                AdCreative.campaign_id == campaign_id,
            )
        )
        return row

    async def list_approved_active_creatives(
        self,
        *,
        placement: str,
        now: datetime,
    ) -> list[tuple[Advertiser, AdCampaign, AdCreative, int, int]]:
        """Return approved active creatives ordered fairly for continuous multi-company rotation."""
        imp_subq = (
            select(
                AdImpression.campaign_id.label("cid"),
                func.count(AdImpression.id).label("imp_count"),
            )
            .group_by(AdImpression.campaign_id)
            .subquery()
        )
        clk_subq = (
            select(
                AdClick.campaign_id.label("cid"),
                func.count(AdClick.id).label("clk_count"),
            )
            .group_by(AdClick.campaign_id)
            .subquery()
        )
        stmt = (
            select(
                Advertiser,
                AdCampaign,
                AdCreative,
                func.coalesce(imp_subq.c.imp_count, 0),
                func.coalesce(clk_subq.c.clk_count, 0),
            )
            .join(AdCampaign, AdCampaign.advertiser_id == Advertiser.id)
            .join(AdCreative, AdCreative.campaign_id == AdCampaign.id)
            .outerjoin(imp_subq, imp_subq.c.cid == AdCampaign.id)
            .outerjoin(clk_subq, clk_subq.c.cid == AdCampaign.id)
            .where(
                Advertiser.status == "active",
                AdCampaign.placement == placement,
                AdCampaign.status == "active",
                AdCampaign.approval_status == "approved",
                AdCreative.is_active.is_(True),
                or_(AdCampaign.starts_at.is_(None), AdCampaign.starts_at <= now),
                or_(AdCampaign.ends_at.is_(None), AdCampaign.ends_at >= now),
            )
            .order_by(
                func.coalesce(imp_subq.c.imp_count, 0).asc(),
                AdCampaign.priority.asc(),
                AdCampaign.created_at.asc(),
            )
            .limit(20)
        )
        rows = (await self._session.execute(stmt)).all()
        return [(r[0], r[1], r[2], int(r[3] or 0), int(r[4] or 0)) for r in rows]

    async def record_impression(
        self,
        *,
        campaign_id: uuid.UUID,
        creative_id: uuid.UUID,
        placement: str,
        surface_path: str,
    ) -> None:
        self._session.add(
            AdImpression(
                campaign_id=campaign_id,
                creative_id=creative_id,
                placement=placement,
                surface_path=surface_path,
            )
        )
        await self._session.flush()

    async def record_click(
        self,
        *,
        campaign_id: uuid.UUID,
        creative_id: uuid.UUID,
        placement: str,
        surface_path: str,
    ) -> None:
        self._session.add(
            AdClick(
                campaign_id=campaign_id,
                creative_id=creative_id,
                placement=placement,
                surface_path=surface_path,
            )
        )
        await self._session.flush()

    async def list_campaign_telemetry(
        self,
    ) -> list[tuple[AdCampaign, Advertiser, AdCreative | None, int, int]]:
        imp_subq = (
            select(
                AdImpression.campaign_id.label("cid"),
                func.count(AdImpression.id).label("imp_count"),
            )
            .group_by(AdImpression.campaign_id)
            .subquery()
        )
        clk_subq = (
            select(
                AdClick.campaign_id.label("cid"),
                func.count(AdClick.id).label("clk_count"),
            )
            .group_by(AdClick.campaign_id)
            .subquery()
        )
        stmt = (
            select(
                AdCampaign,
                Advertiser,
                AdCreative,
                func.coalesce(imp_subq.c.imp_count, 0),
                func.coalesce(clk_subq.c.clk_count, 0),
            )
            .join(Advertiser, Advertiser.id == AdCampaign.advertiser_id)
            .outerjoin(
                AdCreative,
                (AdCreative.campaign_id == AdCampaign.id) & (AdCreative.is_active.is_(True)),
            )
            .outerjoin(imp_subq, imp_subq.c.cid == AdCampaign.id)
            .outerjoin(clk_subq, clk_subq.c.cid == AdCampaign.id)
            .order_by(AdCampaign.created_at.desc())
        )
        rows = (await self._session.execute(stmt)).all()
        return [(r[0], r[1], r[2], int(r[3] or 0), int(r[4] or 0)) for r in rows]
