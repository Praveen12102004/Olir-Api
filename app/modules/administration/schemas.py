"""Pydantic schemas for admin overview telemetry, platform controls, features, and revenue."""

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

FeatureCategory = Literal[
    "organize",
    "convert-from-pdf",
    "convert-to-pdf",
    "edit",
    "security",
    "optimize",
    "ai",
    "platform",
]
FeatureExecutionMode = Literal["browser", "cloud", "hybrid", "roadmap"]
FeatureStatus = Literal["live", "beta", "coming-soon", "maintenance", "disabled"]
RevenueSourceType = Literal[
    "sponsor_deal",
    "ad_settlement",
    "enterprise_license",
    "partner_api",
    "support_grant",
]
RevenueBillingCycle = Literal["one_time", "monthly", "annual"]
RevenueStatus = Literal["received", "pending", "refunded"]

_FEATURE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_SAFE_ROUTE_RE = re.compile(r"^/[A-Za-z0-9/_-]*$")


class AdminToolUsageStat(BaseModel):
    """Aggregate job volume per PDF tool key."""

    tool_key: str
    job_count: int


class AdminPlatformOverviewResponse(BaseModel):
    """Non-PII operational summary metrics restricted to platform admins."""

    total_users: int
    total_organisations: int
    total_documents: int
    total_jobs: int
    completed_jobs: int
    failed_jobs: int
    published_reviews: int
    active_ad_campaigns: int
    total_ad_impressions: int
    total_ad_clicks: int
    total_leads: int = 0
    new_leads: int = 0
    qualified_leads: int = 0
    leads_pipeline_cents: int = 0
    total_revenue_cents: int = 0
    ad_estimated_revenue_cents: int = 0
    direct_revenue_cents: int = 0
    pending_revenue_cents: int = 0
    active_custom_features: int = 0
    maintenance_mode: bool = False
    ads_global_enabled: bool = True
    pending_ad_approvals: int = 0
    pending_api_key_approvals: int = 0
    top_tools: list[AdminToolUsageStat]


class PlatformControlResponse(BaseModel):
    """Global platform maintenance, public module, and ad-slot flags."""

    model_config = ConfigDict(from_attributes=True)

    maintenance_mode: bool
    maintenance_message: str | None
    public_uploads_enabled: bool
    public_reviews_enabled: bool
    public_leads_enabled: bool
    zero_knowledge_shares_enabled: bool
    ads_global_enabled: bool
    ad_slot_starting_enabled: bool
    ad_slot_processing_enabled: bool
    ad_slot_download_enabled: bool
    ad_rotation_interval_seconds: int = 8
    updated_at: datetime


class UpdatePlatformControlRequest(BaseModel):
    """Admin payload mutating global operational & ad-maintenance switches."""

    model_config = ConfigDict(extra="forbid")

    maintenance_mode: bool | None = None
    maintenance_message: str | None = Field(default=None, max_length=300)
    public_uploads_enabled: bool | None = None
    public_reviews_enabled: bool | None = None
    public_leads_enabled: bool | None = None
    zero_knowledge_shares_enabled: bool | None = None
    ads_global_enabled: bool | None = None
    ad_slot_starting_enabled: bool | None = None
    ad_slot_processing_enabled: bool | None = None
    ad_slot_download_enabled: bool | None = None
    ad_rotation_interval_seconds: int | None = Field(default=None, ge=3, le=120)


class PlatformFeatureResponse(BaseModel):
    """Dynamic platform tool or capability configuration item."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    feature_key: str
    label: str
    description: str
    category: str
    icon: str
    icon_bg: str
    route_path: str
    execution_mode: str
    status: str
    is_new: bool
    is_public: bool
    sort_order: int
    created_at: datetime
    updated_at: datetime


class CreatePlatformFeatureRequest(BaseModel):
    """Admin payload adding a dynamic tool or capability flag."""

    model_config = ConfigDict(extra="forbid")

    feature_key: str = Field(min_length=2, max_length=64)
    label: str = Field(min_length=2, max_length=80)
    description: str = Field(min_length=6, max_length=300)
    category: FeatureCategory = "platform"
    icon: str = Field(default="✨", min_length=1, max_length=16)
    icon_bg: str = Field(default="#8B5CF6", min_length=7, max_length=7)
    route_path: str = Field(default="/tools", min_length=1, max_length=128)
    execution_mode: FeatureExecutionMode = "hybrid"
    status: FeatureStatus = "live"
    is_new: bool = True
    is_public: bool = True
    sort_order: int = Field(default=100, ge=0, le=9999)

    @field_validator("feature_key")
    @classmethod
    def check_feature_key(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _FEATURE_KEY_RE.match(cleaned):
            raise ValueError("feature_key must contain only lowercase letters, numbers, - or _.")
        return cleaned

    @field_validator("icon_bg")
    @classmethod
    def check_icon_bg(cls, value: str) -> str:
        cleaned = value.strip()
        if not _HEX_COLOR_RE.match(cleaned):
            raise ValueError("icon_bg must be a valid 6-digit hex color like #8B5CF6.")
        return cleaned

    @field_validator("route_path")
    @classmethod
    def check_route_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SAFE_ROUTE_RE.match(cleaned):
            raise ValueError("route_path must be an internal path starting with '/'.")
        return cleaned


class UpdatePlatformFeatureRequest(BaseModel):
    """Admin payload toggling or updating an existing dynamic feature."""

    model_config = ConfigDict(extra="forbid")

    label: str | None = Field(default=None, min_length=2, max_length=80)
    description: str | None = Field(default=None, min_length=6, max_length=300)
    category: FeatureCategory | None = None
    icon: str | None = Field(default=None, min_length=1, max_length=16)
    icon_bg: str | None = Field(default=None, min_length=7, max_length=7)
    route_path: str | None = Field(default=None, min_length=1, max_length=128)
    execution_mode: FeatureExecutionMode | None = None
    status: FeatureStatus | None = None
    is_new: bool | None = None
    is_public: bool | None = None
    sort_order: int | None = Field(default=None, ge=0, le=9999)


class PublicPlatformConfigResponse(BaseModel):
    """Non-PII public platform flags and published dynamic features."""

    maintenance_mode: bool
    maintenance_message: str | None
    public_uploads_enabled: bool
    public_reviews_enabled: bool
    public_leads_enabled: bool
    zero_knowledge_shares_enabled: bool
    ads_global_enabled: bool
    ad_slot_starting_enabled: bool
    ad_slot_processing_enabled: bool
    ad_slot_download_enabled: bool
    ad_rotation_interval_seconds: int = 8
    features: list[PlatformFeatureResponse]


class RevenueEntryResponse(BaseModel):
    """Serialized revenue transaction entry."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    source_type: str
    counterparty: str | None
    amount_cents: int
    currency: str
    billing_cycle: str
    status: str
    reference_code: str | None
    notes: str | None
    recorded_at: datetime
    created_at: datetime


class CreateRevenueEntryRequest(BaseModel):
    """Admin payload logging sponsor, license, API, or settlement revenue."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=2, max_length=140)
    source_type: RevenueSourceType = "sponsor_deal"
    counterparty: str | None = Field(default=None, max_length=120)
    amount_cents: int = Field(ge=0, le=500_000_000)
    currency: str = Field(default="USD", min_length=3, max_length=8)
    billing_cycle: RevenueBillingCycle = "one_time"
    status: RevenueStatus = "received"
    reference_code: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=500)


class UpdateRevenueEntryRequest(BaseModel):
    """Admin payload updating status or amount on a revenue ledger item."""

    model_config = ConfigDict(extra="forbid")

    status: RevenueStatus | None = None
    amount_cents: int | None = Field(default=None, ge=0, le=500_000_000)
    notes: str | None = Field(default=None, max_length=500)


class AdminRevenueOverviewResponse(BaseModel):
    """Consolidated revenue breakdown across Ad Slots and direct sponsor/enterprise deals."""

    total_revenue_cents: int
    direct_received_cents: int
    direct_pending_cents: int
    ad_estimated_cents: int
    monthly_recurring_cents: int
    items: list[RevenueEntryResponse]


class AdminUserControlItem(BaseModel):
    """Sanitized platform user record exposed strictly to admin controls (no secrets)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str
    platform_role: str
    status: str
    created_at: datetime
    last_login_at: datetime | None


class AdminUserListResponse(BaseModel):
    """Admin directory of platform users."""

    items: list[AdminUserControlItem]
    total: int


class UpdateAdminUserControlRequest(BaseModel):
    """Admin governance action on user role or active/suspended status."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "suspended"] | None = None
    platform_role: Literal["user", "admin"] | None = None
