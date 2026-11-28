"""Pydantic schemas for public and moderated community reviews."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ReviewItemResponse(BaseModel):
    """Public representation of a persisted platform review."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    author_name: str
    rating: int
    tool_used: str
    comment: str
    moderation_status: str
    created_at: datetime


class ReviewListResponse(BaseModel):
    """Paginated published review feed with aggregate score summary."""

    items: list[ReviewItemResponse]
    total_published: int
    average_rating: float


class CreateReviewRequest(BaseModel):
    """Validated submission payload for a new public review."""

    model_config = ConfigDict(extra="forbid")

    author_name: str = Field(min_length=1, max_length=80)
    rating: int = Field(ge=1, le=5)
    tool_used: str = Field(min_length=2, max_length=80)
    comment: str = Field(min_length=5, max_length=1000)

    @field_validator("author_name", "tool_used", "comment")
    @classmethod
    def clean_nonblank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class ModerateReviewRequest(BaseModel):
    """Admin moderation update for a review record."""

    model_config = ConfigDict(extra="forbid")

    moderation_status: Literal["published", "hidden", "flagged"]
