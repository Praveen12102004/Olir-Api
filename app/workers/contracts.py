"""Structured IPC request/response contracts and dispatcher protocol for isolated workers."""

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

WorkerOperation = Literal[
    "inspect_pdf",
    "render_thumbnail",
    "delete_pages",
    "reorder_pages",
    "rotate_pages",
    "extract_pages",
    "merge_pdfs",
    "split_pdf",
    "protect_pdf",
    "unlock_pdf",
    "sanitize_pdf",
    "redact_pdf",
    "inspect_pii",
    "compress_pdf",
    "repair_pdf",
    "auto_fix_health",
    "pdf_to_docx",
    "pdf_to_xlsx",
    "pdf_to_pptx",
    "pdf_to_structured_text",
    "pdf_to_images",
    "pdf_to_pdfa",
    "office_to_pdf",
    "markup_to_pdf",
    "zip_to_pdf",
    "images_to_pdf",
    "url_to_pdf",
    "ocr_pdf",
    "ocr_page_words",
    "compare_pdfs",
    "inspect_pdf_health",
    "extract_intelligence",
    "chat_with_pdf",
    "generate_questions",
    "extract_translation_segments",
    "flatten_pdf",
    "fit_target_size",
    "smart_clean",
    "safe_send_shield",
    "inspect_forms",
    "fill_forms",
    "sign_pdf",
    "watermark_pdf",
    "page_numbers",
]


@dataclass(frozen=True, slots=True)
class WorkerArtifactPayload:
    """Output file generated inside isolated worker scratch space."""

    filename: str
    mime_type: str
    data: bytes
    page_count: int | None
    sha256_checksum: str


@dataclass(frozen=True, slots=True)
class WorkerTaskRequest:
    """Sanitized processing instruction passed from backend service to isolated worker."""

    operation: WorkerOperation
    input_blobs: list[bytes]
    parameters: dict[str, Any] = field(default_factory=dict)
    max_upload_bytes: int = 50 * 1024 * 1024
    max_pdf_pages: int = 500
    max_merge_files: int = 20
    timeout_seconds: int = 60


@dataclass(frozen=True, slots=True)
class WorkerTaskResult:
    """Verified outcome returned by isolated worker process."""

    status: Literal["ok", "error"]
    duration_ms: int
    inspection: dict[str, Any] | None = None
    artifacts: list[WorkerArtifactPayload] = field(default_factory=list)
    error_code: str | None = None
    error_message: str | None = None
    error_status_code: int = 422
    retryable: bool = False


class WorkerDispatcher(Protocol):
    """Execution abstraction decoupling domain services from subprocess vs Celery runners."""

    async def run_task(self, request: WorkerTaskRequest) -> WorkerTaskResult:
        """Execute PDF task outside the main API process and return structured result."""
        ...
