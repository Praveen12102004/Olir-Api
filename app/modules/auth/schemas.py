"""Pydantic schemas for authentication initiation, session state, and responses."""

import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.constants import MAX_USERNAME_LENGTH, MIN_USERNAME_LENGTH
from app.modules.organisations.schemas import OrganisationSummaryResponse
from app.modules.users.schemas import UserPublicResponse

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class PasswordLoginRequest(BaseModel):
    """Validated local username + password login request."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=MIN_USERNAME_LENGTH, max_length=MAX_USERNAME_LENGTH)
    password: str = Field(min_length=1, max_length=128)
    next_path: str | None = None

    @field_validator("username")
    @classmethod
    def validate_username_format(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < MIN_USERNAME_LENGTH or not _USERNAME_RE.match(cleaned):
            raise ValueError("Username may contain letters, digits, dots, underscores, or hyphens.")
        return cleaned


class GoogleAuthInitRequest(BaseModel):
    """Optional request body when initiating Google OAuth sign-in."""

    model_config = ConfigDict(extra="forbid")

    next_path: str | None = None


class GoogleAuthInitResponse(BaseModel):
    """Google OIDC authorization URL payload."""

    authorization_url: str
    expires_in: int


class AuthSessionInfo(BaseModel):
    """Safe metadata describing an active authenticated session."""

    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    is_current: bool


class AuthMeResponse(BaseModel):
    """Current authenticated session context returned to the frontend shell."""

    user: UserPublicResponse
    organisations: list[OrganisationSummaryResponse]
    session: AuthSessionInfo
    csrf_token: str


class SessionListResponse(BaseModel):
    """List of active multi-device sessions for the authenticated user."""

    sessions: list[AuthSessionInfo]
