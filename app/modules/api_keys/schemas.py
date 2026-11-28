"""Pydantic schemas for Partner API key intake, admin approval, and usage metrics."""

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PartnerPlanTier = Literal["sandbox_free", "growth_metered", "enterprise_unlimited"]
PartnerKeyApprovalStatus = Literal["pending", "approved", "rejected", "revoked"]

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class PartnerApiKeyRequestPayload(BaseModel):
    """Public B2B partner API key application (starts in Pending Admin Approval)."""

    model_config = ConfigDict(extra="forbid")

    company_name: str = Field(min_length=2, max_length=120)
    contact_email: str = Field(min_length=5, max_length=255)
    plan_tier: PartnerPlanTier = "growth_metered"
    use_case: str | None = Field(default=None, max_length=300)

    @field_validator("contact_email")
    @classmethod
    def check_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError("Valid contact email is required.")
        return cleaned


class ApprovePartnerApiKeyPayload(BaseModel):
    """Optional Admin rate/pricing override when approving a Partner API request."""

    model_config = ConfigDict(extra="forbid")

    monthly_price_cents: int | None = Field(default=None, ge=0, le=50_000_000)
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=5000)


class PartnerApiKeySummaryResponse(BaseModel):
    """Sanitized partner API key item (never exposes key_hash or plaintext key after issuance)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    company_name: str
    contact_email: str
    use_case: str | None
    key_prefix: str
    plan_tier: str
    approval_status: str
    monthly_price_cents: int
    rate_limit_per_minute: int
    requests_count: int
    last_used_at: datetime | None
    approved_at: datetime | None
    created_at: datetime


class PartnerApiKeyIssuedResponse(BaseModel):
    """One-time response delivered to Admin when approving a Partner API key."""

    key: PartnerApiKeySummaryResponse
    plaintext_api_key: str


class AdminPartnerApiKeyListResponse(BaseModel):
    """Consolidated list and summary counters for Partner API key governance."""

    items: list[PartnerApiKeySummaryResponse]
    total: int
    pending_count: int
    approved_count: int
    total_requests: int
    monthly_committed_cents: int
