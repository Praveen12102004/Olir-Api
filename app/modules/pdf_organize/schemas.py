"""Strict Pydantic v2 request schemas for PDF organization endpoints."""

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class DeletePagesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    pages_to_delete: list[int] = Field(min_length=1, max_length=5000)
    output_filename: str | None = Field(default="edited.pdf", max_length=200)


class ReorderPagesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    page_order: list[int] = Field(min_length=1, max_length=5000)
    output_filename: str | None = Field(default="reordered.pdf", max_length=200)


class RotatePagesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    page_rotations: dict[int, int] | None = None
    rotate_all_degrees: int | None = None
    output_filename: str | None = Field(default="rotated.pdf", max_length=200)


class ExtractPagesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    pages: list[int] = Field(min_length=1, max_length=5000)
    output_filename: str | None = Field(default="extracted.pdf", max_length=200)


class MergePdfsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_ids: list[uuid.UUID] = Field(min_length=2, max_length=50)
    output_filename: str | None = Field(default="merged.pdf", max_length=200)


class SplitPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    mode: Literal["individual", "ranges"]
    ranges: list[str] | None = None
    output_prefix: str | None = Field(default="split", max_length=120)
    include_zip: bool = True
