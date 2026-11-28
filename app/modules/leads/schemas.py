"""Pydantic schemas for public lead submission and admin pipeline management."""

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

LeadInterestType = Literal["sponsor", "business_workspace", "enterprise_api", "newsletter"]
LeadStatus = Literal["new", "contacted", "qualified", "archived"]

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class CreateLeadRequest(BaseModel):
    """Public inquiry intake request with strict validation."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=255)
    company: str | None = Field(default=None, max_length=120)
    interest_type: LeadInterestType = "sponsor"
    message: str | None = Field(default=None, max_length=1000)
    source_path: str = Field(default="/", max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError("Enter a valid business or personal email address.")
        return cleaned

    @field_validator("source_path")
    @classmethod
    def sanitize_source_path(cls, value: str) -> str:
        cleaned = value.strip() or "/"
        if not cleaned.startswith("/"):
            return "/"
        return cleaned.split("?", 1)[0][:128]


class UpdateLeadRequest(BaseModel):
    """Admin lead workflow status and estimated deal pipeline update."""

    model_config = ConfigDict(extra="forbid")

    status: LeadStatus | None = None
    estimated_deal_cents: int | None = Field(default=None, ge=0, le=100_000_000)


class LeadItemResponse(BaseModel):
    """Serialized lead inquiry item."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    company: str | None
    interest_type: str
    message: str | None
    source_path: str
    estimated_deal_cents: int
    status: str
    created_at: datetime
    updated_at: datetime


class AdminLeadListResponse(BaseModel):
    """Consolidated admin lead list and summary pipeline metrics."""

    items: list[LeadItemResponse]
    total: int
    new_count: int
    qualified_count: int
    pipeline_value_cents: int
