"""Pydantic schemas for approval-gated sponsorships and multi-company rotating ad loops."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator

PlacementStage = Literal["starting", "processing", "download"]
SponsorScope = Literal["starting", "processing", "download", "all_stages"]


class PublicAdCreativeResponse(BaseModel):
    """Sanitized sponsor card creative served to AdSlot without document context."""

    campaign_id: uuid.UUID
    creative_id: uuid.UUID
    advertiser_name: str
    placement: PlacementStage
    headline: str
    body_text: str
    cta_label: str
    target_url: str
    badge_text: str


class PublicAdSlotResponse(BaseModel):
    """Response for GET /api/v1/ads/slot/{placement} supporting multi-company Ad Loop."""

    placement: PlacementStage
    active_creative: PublicAdCreativeResponse | None
    loop_creatives: list[PublicAdCreativeResponse] = []
    rotation_interval_seconds: int = 8
    total_active_in_slot: int = 0
    ads_enabled: bool = True
    maintenance_mode: bool = False


class RecordAdClickRequest(BaseModel):
    """Payload recording an anonymous sponsor CTA click."""

    model_config = ConfigDict(extra="forbid")

    campaign_id: uuid.UUID
    creative_id: uuid.UUID
    placement: PlacementStage
    surface_path: str = Field(default="/", max_length=128)

    @field_validator("surface_path")
    @classmethod
    def sanitize_surface(cls, value: str) -> str:
        cleaned = value.strip() or "/"
        if not cleaned.startswith("/"):
            return "/"
        return cleaned.split("?", 1)[0][:128]


class RecordAdImpressionRequest(BaseModel):
    """Payload recording an anonymous loop impression when rotating creatives display."""

    model_config = ConfigDict(extra="forbid")

    campaign_id: uuid.UUID
    creative_id: uuid.UUID
    placement: PlacementStage
    surface_path: str = Field(default="/", max_length=128)

    @field_validator("surface_path")
    @classmethod
    def sanitize_surface(cls, value: str) -> str:
        cleaned = value.strip() or "/"
        if not cleaned.startswith("/"):
            return "/"
        return cleaned.split("?", 1)[0][:128]


class SponsorBookingRequest(BaseModel):
    """Public sponsor booking request; always enters Pending Admin Approval queue."""

    model_config = ConfigDict(extra="forbid")

    company_name: str = Field(min_length=2, max_length=120)
    contact_email: str = Field(min_length=5, max_length=255)
    website_url: AnyHttpUrl | None = None
    placement_scope: SponsorScope = "starting"
    headline: str = Field(min_length=3, max_length=140)
    body_text: str = Field(min_length=5, max_length=300)
    cta_label: str = Field(default="Learn More", min_length=2, max_length=48)
    target_url: AnyHttpUrl
    badge_text: str = Field(default="SPONSORED", min_length=2, max_length=40)
    proposed_flat_fee_cents: int = Field(default=0, ge=0, le=100_000_000)
    proposed_cpm_cents: int = Field(default=0, ge=0, le=1_000_000)
    proposed_cpc_cents: int = Field(default=0, ge=0, le=1_000_000)
    proposed_budget_cents: int | None = Field(default=None, ge=0, le=500_000_000)


class SponsorBookingResponse(BaseModel):
    """Acknowledgement returned to sponsor confirming campaign awaits Admin approval."""

    advertiser_id: uuid.UUID
    campaign_ids: list[uuid.UUID]
    approval_status: str
    message: str


class AdvertiserResponse(BaseModel):
    """Admin view of sponsor organization."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    contact_email: str | None
    website_url: str | None
    status: str
    created_at: datetime


class CreateAdvertiserRequest(BaseModel):
    """Admin payload creating a sponsor entity."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    contact_email: str | None = Field(default=None, max_length=255)
    website_url: AnyHttpUrl | None = None
    require_approval: bool = False


class UpdateAdvertiserRequest(BaseModel):
    """Admin maintenance update on sponsor status or contact details."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["pending_approval", "active", "paused", "archived", "rejected"] | None = None
    name: str | None = Field(default=None, min_length=2, max_length=120)
    contact_email: str | None = Field(default=None, max_length=255)
    website_url: AnyHttpUrl | None = None


class CreateCampaignRequest(BaseModel):
    """Admin payload creating a campaign alongside its primary ad creative and rate terms."""

    model_config = ConfigDict(extra="forbid")

    advertiser_id: uuid.UUID
    title: str = Field(min_length=2, max_length=160)
    placement: PlacementStage
    priority: int = Field(default=10, ge=1, le=1000)
    headline: str = Field(min_length=3, max_length=140)
    body_text: str = Field(min_length=5, max_length=300)
    cta_label: str = Field(default="Learn More", min_length=2, max_length=48)
    target_url: AnyHttpUrl
    badge_text: str = Field(default="SPONSORED", min_length=2, max_length=40)
    cpm_cents: int = Field(default=0, ge=0, le=1_000_000)
    cpc_cents: int = Field(default=0, ge=0, le=1_000_000)
    flat_fee_cents: int = Field(default=0, ge=0, le=100_000_000)
    budget_cents: int | None = Field(default=None, ge=0, le=500_000_000)
    require_approval: bool = False


class RejectCampaignRequest(BaseModel):
    """Admin rejection reason payload."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=300)


class UpdateCampaignStatusRequest(BaseModel):
    """Admin status toggle & creative/pricing maintenance for an advertising campaign."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["pending_approval", "draft", "active", "paused", "ended", "rejected"] | None = (
        None
    )
    placement: PlacementStage | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    headline: str | None = Field(default=None, min_length=3, max_length=140)
    body_text: str | None = Field(default=None, min_length=5, max_length=300)
    cta_label: str | None = Field(default=None, min_length=2, max_length=48)
    target_url: AnyHttpUrl | None = None
    badge_text: str | None = Field(default=None, min_length=2, max_length=40)
    cpm_cents: int | None = Field(default=None, ge=0, le=1_000_000)
    cpc_cents: int | None = Field(default=None, ge=0, le=1_000_000)
    flat_fee_cents: int | None = Field(default=None, ge=0, le=100_000_000)
    budget_cents: int | None = Field(default=None, ge=0, le=500_000_000)


class AdminCampaignSummaryResponse(BaseModel):
    """Campaign telemetry, pricing, approval state, estimated revenue, and creative summary."""

    id: uuid.UUID
    advertiser_id: uuid.UUID
    advertiser_name: str
    title: str
    placement: str
    status: str
    approval_status: str = "approved"
    rejection_reason: str | None = None
    reviewed_at: datetime | None = None
    priority: int
    headline: str
    body_text: str = ""
    cta_label: str = "Learn More"
    badge_text: str = "SPONSORED"
    target_url: str
    cpm_cents: int = 0
    cpc_cents: int = 0
    flat_fee_cents: int = 0
    budget_cents: int | None = None
    impressions: int
    clicks: int
    ctr_percent: float = 0.0
    estimated_revenue_cents: int = 0
    created_at: datetime


class AdminAdsOverviewResponse(BaseModel):
    """Consolidated admin ads telemetry, pending approvals, loop interval, and entities."""

    advertisers: list[AdvertiserResponse]
    campaigns: list[AdminCampaignSummaryResponse]
    total_impressions: int
    total_clicks: int
    overall_ctr_percent: float = 0.0
    total_estimated_revenue_cents: int = 0
    pending_approvals_count: int = 0
    rotation_interval_seconds: int = 8
    ads_global_enabled: bool = True
    slot_states: dict[str, bool] = {}
