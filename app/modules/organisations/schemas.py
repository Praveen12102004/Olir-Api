"""Pydantic schemas for the organisations module."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class OrganisationSummaryResponse(BaseModel):
    """Organisation membership summary exposed to authenticated members."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    organisation_type: str
    status: str
    role: str
    joined_at: datetime | None
    created_at: datetime


class OrganisationDetailResponse(OrganisationSummaryResponse):
    """Detailed workspace metadata returned to verified organisation members."""

    created_by: uuid.UUID
    settings: dict[str, Any]
    updated_at: datetime
