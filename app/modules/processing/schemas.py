"""Pydantic schemas for hybrid routing, job tracking, capabilities, and signed downloads."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class RouteDecisionRequest(BaseModel):
    """Client parameters evaluated by the central Hybrid Processing Router."""

    model_config = ConfigDict(extra="forbid")

    operation: str = Field(min_length=2, max_length=64)
    total_bytes: int = Field(ge=0)
    page_count: int = Field(ge=0)
    file_count: int = Field(default=1, ge=1, le=100)
    is_encrypted: bool = False
    device_memory_gb: float | None = Field(default=None, ge=0.25, le=256.0)
    privacy_mode: Literal["auto", "browser_preferred", "cloud_required"] = "auto"


class RouteDecisionResponse(BaseModel):
    """Deterministic engine selection recommendation."""

    operation: str
    selected_engine: Literal["browser", "cloud"]
    browser_eligible: bool
    cloud_eligible: bool
    reason: str
    fallback_engine: Literal["browser", "cloud"] | None = None
    limits: dict[str, int]


class CapabilityItemResponse(BaseModel):
    """Capability registry item describing tool availability and routing limits."""

    tool_key: str
    family: str
    label: str
    description: str
    status: Literal["implemented", "planned"]
    browser_supported: bool
    cloud_supported: bool
    min_files: int
    max_files: int


class CapabilityListResponse(BaseModel):
    """Catalog of platform tool capabilities and configurable resource bounds."""

    capabilities: list[CapabilityItemResponse]
    limits: dict[str, int]


class ProcessingJobEventResponse(BaseModel):
    """Timeline entry for a processing job."""

    id: uuid.UUID
    status: str
    progress_percent: int
    message: str
    created_at: datetime


class ProcessingOutputResponse(BaseModel):
    """Downloadable output metadata for a completed processing job."""

    id: uuid.UUID
    output_index: int
    filename: str
    mime_type: str
    byte_size: int
    sha256_checksum: str
    page_count: int | None = None
    verified: bool
    created_at: datetime


class ProcessingErrorResponse(BaseModel):
    """Safe error record attached to a failed processing job."""

    id: uuid.UUID
    error_code: str
    safe_message: str
    retryable: bool
    details: dict[str, Any]
    created_at: datetime


class ProcessingJobSummaryResponse(BaseModel):
    """List view of a processing job for history tables."""

    id: uuid.UUID
    organisation_id: uuid.UUID
    created_by_user_id: uuid.UUID
    tool_key: str
    execution_mode: str
    status: str
    progress_percent: int
    input_summary: dict[str, Any]
    parameters: dict[str, Any]
    result_summary: dict[str, Any]
    output_count: int = 0
    started_at: datetime | None = None
    completed_at: datetime | None = None
    expires_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ProcessingJobDetailResponse(ProcessingJobSummaryResponse):
    """Complete job view with state events, outputs, and safe errors."""

    events: list[ProcessingJobEventResponse]
    outputs: list[ProcessingOutputResponse]
    errors: list[ProcessingErrorResponse]


class RecordBrowserJobRequest(BaseModel):
    """Metadata telemetry record submitted after an in-browser pdf-lib execution completes."""

    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    tool_key: str = Field(min_length=2, max_length=64)
    input_document_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    parameters: dict[str, Any] = Field(default_factory=dict)
    output_page_count: int | None = Field(default=None, ge=0, le=5000)
    output_byte_size: int | None = Field(default=None, ge=0)
    duration_ms: int = Field(default=1, ge=0, le=3_600_000)
    status: Literal["completed", "failed"] = "completed"
    error_message: str | None = Field(default=None, max_length=500)


class DownloadTokenResponse(BaseModel):
    """Short-lived HMAC-signed URL token for output download."""

    output_id: uuid.UUID
    download_url: str
    expires_at: datetime
