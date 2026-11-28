"""Pydantic schemas for the users module."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.constants import MAX_DISPLAY_NAME_LENGTH
from app.shared.validators import validate_bcp47_locale, validate_iana_timezone


class UserPublicResponse(BaseModel):
    """Public-safe representation of a platform user."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str
    given_name: str | None
    family_name: str | None
    avatar_url: str | None
    locale: str
    timezone: str
    platform_role: str
    status: str
    email_verified: bool
    created_at: datetime
    last_login_at: datetime | None


class UserProfileUpdateRequest(BaseModel):
    """Validated payload for updating mutable profile fields."""

    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=MAX_DISPLAY_NAME_LENGTH)
    given_name: str | None = Field(default=None, max_length=80)
    family_name: str | None = Field(default=None, max_length=80)
    locale: str | None = Field(default=None, min_length=2, max_length=35)
    timezone: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("display_name", "given_name", "family_name")
    @classmethod
    def strip_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("display_name")
    @classmethod
    def display_name_non_empty(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("Display name cannot be blank.")
        return value

    @field_validator("locale")
    @classmethod
    def check_locale(cls, value: str | None) -> str | None:
        return None if value is None else validate_bcp47_locale(value)

    @field_validator("timezone")
    @classmethod
    def check_timezone(cls, value: str | None) -> str | None:
        return None if value is None else validate_iana_timezone(value)


class UserPreferencesResponse(BaseModel):
    """User preferences payload."""

    preferences: dict[str, Any]
    updated_at: datetime


class UserPreferencesUpdateRequest(BaseModel):
    """Validated user preferences replacement payload."""

    model_config = ConfigDict(extra="forbid")

    preferences: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("preferences")
    @classmethod
    def validate_preferences_bounds(
        cls,
        value: dict[str, str | int | float | bool | None],
    ) -> dict[str, str | int | float | bool | None]:
        if len(value) > 50:
            raise ValueError("Too many preference keys supplied.")
        for key, item_val in value.items():
            if not key or len(key) > 64:
                raise ValueError("Preference keys must be 1..64 characters long.")
            if isinstance(item_val, str) and len(item_val) > 256:
                raise ValueError("Preference string values cannot exceed 256 characters.")
        return value
