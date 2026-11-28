"""Standardized pagination request parameters and response envelopes."""

from pydantic import BaseModel, ConfigDict, Field


class PaginationParams(BaseModel):
    """Validated offset/limit pagination parameters."""

    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=20, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class PaginatedResponse[T](BaseModel):
    """Consistent paginated list response."""

    items: list[T]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
