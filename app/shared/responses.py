"""Standardized Pydantic API response envelopes."""

from typing import Any, Literal

from pydantic import BaseModel


class ErrorDetail(BaseModel):
    """Public error payload structure without internal implementation details."""

    code: str
    message: str
    request_id: str | None = None
    details: dict[str, Any] | None = None


class ErrorResponse(BaseModel):
    """Top-level error envelope."""

    error: ErrorDetail


class MessageResponse(BaseModel):
    """Simple confirmation envelope."""

    message: str


class HealthLiveResponse(BaseModel):
    """Liveness probe response."""

    status: Literal["ok"] = "ok"


class HealthReadyResponse(BaseModel):
    """Readiness probe response."""

    status: Literal["ready", "not_ready"]
    checks: dict[str, str]
