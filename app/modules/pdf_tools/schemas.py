"""Validated Pydantic v2 schemas for PDF security, optimization, conversion, QA, and signing."""

import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ProtectPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    user_password: str = Field(min_length=4, max_length=128)
    owner_password: str | None = Field(default=None, max_length=128)
    allow_printing: bool = True
    allow_copying: bool = False
    output_filename: str | None = Field(default=None, max_length=180)


class UnlockPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    password: str = Field(min_length=1, max_length=128)
    output_filename: str | None = Field(default=None, max_length=180)


class SanitizePdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    strip_javascript: bool = True
    strip_embedded_files: bool = True
    strip_metadata: bool = True
    output_filename: str | None = Field(default=None, max_length=180)


class RedactBoxInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    page_number: int = Field(ge=1, le=5000)
    x: float = Field(ge=0.0, le=1.0)
    y: float = Field(ge=0.0, le=1.0)
    width: float = Field(gt=0.0, le=1.0)
    height: float = Field(gt=0.0, le=1.0)


class RedactPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    terms: list[str] = Field(default_factory=list, max_length=50)
    page_boxes: list[RedactBoxInput] = Field(default_factory=list, max_length=200)
    wipe_metadata: bool = True
    output_filename: str | None = Field(default=None, max_length=180)


class CompressPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    level: Literal["low", "balanced", "extreme"] = "balanced"
    output_filename: str | None = Field(default=None, max_length=180)


class RepairPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    output_filename: str | None = Field(default=None, max_length=180)


class ConvertFromPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    target_format: Literal[
        "docx",
        "xlsx",
        "pptx",
        "html",
        "markdown",
        "csv",
        "json",
        "images_jpeg",
        "images_png",
        "embedded_images",
        "pdfa",
    ]
    output_filename: str | None = Field(default=None, max_length=180)


class ComparePdfsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    left_document_id: uuid.UUID
    right_document_id: uuid.UUID
    output_filename: str | None = Field(default=None, max_length=180)


class OcrPdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    language: str = Field(default="eng", min_length=2, max_length=24)
    output_filename: str | None = Field(default=None, max_length=180)


class InspectDocumentAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    max_sentences: int = Field(default=7, ge=1, le=20)


class AutoFixQaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    target_page_size: Literal["keep", "a4", "letter"] = "keep"
    output_filename: str | None = Field(default=None, max_length=180)


class FillFormsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    field_values: dict[str, str | bool] = Field(min_length=1, max_length=200)
    output_filename: str | None = Field(default=None, max_length=180)


class SignPdfSimpleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    signer_name: str = Field(min_length=2, max_length=80)
    signer_email: str | None = Field(default=None, max_length=255)
    reason: str = Field(default="Document approval", min_length=2, max_length=120)
    page_number: int | None = Field(default=None, ge=1, le=5000)
    add_audit_page: bool = True
    output_filename: str | None = Field(default=None, max_length=180)
