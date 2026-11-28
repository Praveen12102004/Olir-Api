"""Pydantic schemas for reusable multi-step workspace PDF automation workflows."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

AllowedWorkflowOperation = Literal[
    "sanitize_pdf",
    "compress_pdf",
    "watermark_pdf",
    "page_numbers",
    "pdf_to_pdfa",
    "protect_pdf",
    "repair_pdf",
]


class WorkflowStepInput(BaseModel):
    """Validated step entry inside a multi-step PDF automation template."""

    model_config = ConfigDict(extra="forbid")

    operation: AllowedWorkflowOperation
    parameters: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class CreateWorkflowTemplateRequest(BaseModel):
    """Create a reusable multi-step workspace automation template."""

    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    steps: list[WorkflowStepInput] = Field(min_length=1, max_length=8)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Workflow name must be at least 2 characters.")
        return cleaned


class WorkflowTemplateResponse(BaseModel):
    """Workspace automation template response."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organisation_id: uuid.UUID
    created_by_user_id: uuid.UUID
    name: str
    description: str | None
    steps: list[dict[str, Any]]
    is_active: bool
    created_at: datetime
    updated_at: datetime


class RunWorkflowRequest(BaseModel):
    """Execute a saved workflow template sequentially on a workspace PDF."""

    model_config = ConfigDict(extra="forbid")

    organisation_id: uuid.UUID
    document_id: uuid.UUID
    output_filename: str | None = Field(default=None, max_length=180)
