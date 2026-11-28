"""Pydantic response and query schemas for the documents module."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DocumentPageBoxResponse(BaseModel):
    """Geometry of an inspected PDF page."""

    page_number: int = Field(ge=1)
    width_pt: float = Field(ge=0.0)
    height_pt: float = Field(ge=0.0)
    rotation: int


class DocumentMetadataResponse(BaseModel):
    """Inspected document metadata and structural security flags."""

    pdf_version: str | None = None
    author: str | None = None
    creator: str | None = None
    producer: str | None = None
    subject: str | None = None
    keywords: str | None = None
    page_boxes: list[DocumentPageBoxResponse] = Field(default_factory=list)
    security_flags: dict[str, Any] = Field(default_factory=dict)


class DocumentSummaryResponse(BaseModel):
    """Workspace document list item."""

    model_config = ConfigDict(from_attributes=False)

    id: uuid.UUID
    organisation_id: uuid.UUID
    uploaded_by_user_id: uuid.UUID
    original_filename: str
    title: str
    mime_type: str
    byte_size: int
    sha256_checksum: str
    page_count: int
    status: str
    is_encrypted: bool
    has_javascript: bool
    has_embedded_files: bool
    warnings: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class DocumentDetailResponse(DocumentSummaryResponse):
    """Complete document inspection record including current version and page boxes."""

    latest_version_id: uuid.UUID
    version_number: int
    metadata: DocumentMetadataResponse
