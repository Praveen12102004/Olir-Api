"""Hybrid browser-vs-cloud PDF capability registry and deterministic routing engine."""

from dataclasses import dataclass
from typing import Literal

from app.core.constants import (
    BROWSER_MAX_BYTES,
    BROWSER_MAX_MERGE_FILES,
    BROWSER_MAX_PAGES,
    DEFAULT_MAX_MERGE_FILES,
    DEFAULT_MAX_PDF_PAGES,
    DEFAULT_MAX_UPLOAD_BYTES,
)
from app.core.exceptions import BadRequestError

ExecutionMode = Literal["browser", "cloud"]
PrivacyPreference = Literal["auto", "browser_preferred", "cloud_required"]


@dataclass(frozen=True, slots=True)
class ToolCapabilitySpec:
    """Authoritative capability definition for a PDFOLIR operation."""

    tool_key: str
    family: str
    label: str
    description: str
    status: Literal["implemented", "planned"]
    browser_supported: bool
    cloud_supported: bool
    min_files: int
    max_files: int


@dataclass(frozen=True, slots=True)
class ProcessingRouteDecision:
    """Deterministic hybrid execution recommendation returned by the Processing Router."""

    operation: str
    selected_engine: ExecutionMode
    browser_eligible: bool
    cloud_eligible: bool
    reason: str
    fallback_engine: ExecutionMode | None
    limits: dict[str, int]


CAPABILITY_REGISTRY: tuple[ToolCapabilitySpec, ...] = (
    ToolCapabilitySpec(
        tool_key="preview_render",
        family="E",
        label="PDF Preview & Reader",
        description="Render pages interactively using PDF.js canvas with zoom and page navigation.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="delete_pages",
        family="A",
        label="Delete Pages",
        description="Remove selected pages while keeping remaining pages intact.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="reorder_pages",
        family="A",
        label="Reorder Pages",
        description=(
            "Rearrange document page sequences cleanly via drag-and-drop or explicit order."
        ),
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="rotate_pages",
        family="A",
        label="Rotate Pages",
        description="Rotate individual pages or all pages by 90, 180, or 270 degrees.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="extract_pages",
        family="A",
        label="Extract Pages",
        description="Export a selected subset of pages into a new standalone PDF document.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="merge_pdfs",
        family="A",
        label="Merge PDFs",
        description="Combine two or more PDF files in user-defined sequence.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=2,
        max_files=DEFAULT_MAX_MERGE_FILES,
    ),
    ToolCapabilitySpec(
        tool_key="split_pdf",
        family="A",
        label="Split PDF",
        description="Split a PDF into individual pages or custom page ranges with ZIP export.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="ocr_pdf",
        family="G",
        label="OCR & Searchable PDF",
        description=("Convert scanned pages into searchable PDFs using isolated Tesseract worker."),
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="convert_office",
        family="B",
        label="PDF & Office Conversion",
        description=(
            "Convert between PDF, DOCX, XLSX, PPTX, HTML, Markdown, CSV, JSON, URL, and images."
        ),
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=DEFAULT_MAX_MERGE_FILES,
    ),
    ToolCapabilitySpec(
        tool_key="compress_pdf",
        family="F",
        label="Optimize & Compress PDF",
        description="Reduce file size while preserving visual clarity and reporting reductions.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="flatten_pdf",
        family="F",
        label="Flatten PDF",
        description="Bake forms, stamps, watermarks, and annotations into non-editable pages.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="smart_clean",
        family="A",
        label="Smart Clean & Duplex Fix",
        description="Remove blank pages, collate front+back duplex scans, or arrange 2-Up sheets.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=2,
    ),
    ToolCapabilitySpec(
        tool_key="repair_pdf",
        family="F",
        label="Repair PDF",
        description="Salvage damaged XRef tables, headers, and readable pages via qpdf/pypdf.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="protect_pdf",
        family="H",
        label="Protect PDF (AES-256)",
        description="Encrypt PDF files with user/owner passwords and usage restrictions.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="unlock_pdf",
        family="H",
        label="Unlock PDF",
        description="Decrypt password-protected PDF documents using caller-verified password.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="sanitize_pdf",
        family="H",
        label="Sanitize PDF Threats",
        description="Strip active /JavaScript, /OpenAction, /AA, and embedded files safely.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="redact_pdf",
        family="H",
        label="Redact PDF",
        description="Destructively scrub matched text streams, metadata, and flattened regions.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="pii_shield",
        family="H",
        label="Auto-PII Scrub Shield",
        description=(
            "Pre-send scan for Emails, Phones, Luhn Cards, SSN/PAN/Aadhaar IDs & XMP metadata."
        ),
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="compare_pdfs",
        family="K",
        label="Compare PDFs",
        description="Detect text diff and pixel-level visual differences across two PDF versions.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=2,
        max_files=2,
    ),
    ToolCapabilitySpec(
        tool_key="pdf_forms",
        family="I",
        label="PDF Forms Inspect & Fill",
        description="Detect interactive AcroForm fields and populate values into new PDF output.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="sign_pdf",
        family="I",
        label="Electronic Signature Stamp",
        description="Apply simple electronic signature stamp and SHA-256 completion certificate.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="watermark_pdf",
        family="D",
        label="Watermark PDF",
        description="Stamp configurable diagonal text watermarks onto all pages.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="page_numbers",
        family="D",
        label="Add Page Numbers",
        description="Add configurable bottom footer page numbering onto PDF pages.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="pdf_qa",
        family="M",
        label="PDF Health Score & QA Audit",
        description="Inspect XRef warnings, embedded JS triggers, image resolution & link safety.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="extract_intelligence",
        family="J",
        label="Extractive Summary & Entities",
        description="Generate extractive bullet points, keywords, emails, links, and amounts.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="workflow_pipeline",
        family="N",
        label="Automated Multi-Step Workflow",
        description="Execute saved multi-step PDF cleanup, stamp, compress & protect chains.",
        status="implemented",
        browser_supported=False,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
    ToolCapabilitySpec(
        tool_key="ai_translate",
        family="J",
        label="Document Translation",
        description="Browser on-device Translator API or configurable LibreTranslate endpoint.",
        status="implemented",
        browser_supported=True,
        cloud_supported=True,
        min_files=1,
        max_files=1,
    ),
)

_CAPABILITY_BY_KEY: dict[str, ToolCapabilitySpec] = {
    item.tool_key: item for item in CAPABILITY_REGISTRY
}


def get_tool_capability(tool_key: str) -> ToolCapabilitySpec:
    """Look up a registered tool capability or raise BadRequestError."""
    spec = _CAPABILITY_BY_KEY.get(tool_key)
    if spec is None:
        raise BadRequestError(f"Unknown PDF operation: '{tool_key}'.", code="UNKNOWN_TOOL_KEY")
    return spec


def evaluate_processing_route(
    *,
    operation: str,
    total_bytes: int,
    page_count: int,
    file_count: int = 1,
    is_encrypted: bool = False,
    device_memory_gb: float | None = None,
    privacy_mode: PrivacyPreference = "auto",
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
) -> ProcessingRouteDecision:
    """Select browser vs isolated cloud execution deterministically from safe workload rules."""
    spec = get_tool_capability(operation)
    limits = {
        "browser_max_bytes": BROWSER_MAX_BYTES,
        "browser_max_pages": BROWSER_MAX_PAGES,
        "browser_max_merge_files": BROWSER_MAX_MERGE_FILES,
        "cloud_max_upload_bytes": max_upload_bytes,
        "cloud_max_pages": max_pdf_pages,
    }

    if spec.status != "implemented":
        return ProcessingRouteDecision(
            operation=operation,
            selected_engine="cloud",
            browser_eligible=False,
            cloud_eligible=False,
            reason=f"{spec.label} is scheduled on the roadmap ({spec.description}).",
            fallback_engine=None,
            limits=limits,
        )

    low_device_memory = device_memory_gb is not None and device_memory_gb < 2.0
    within_browser_bounds = (
        total_bytes <= BROWSER_MAX_BYTES
        and page_count <= BROWSER_MAX_PAGES
        and file_count <= BROWSER_MAX_MERGE_FILES
        and not is_encrypted
        and not low_device_memory
    )
    browser_eligible = spec.browser_supported and within_browser_bounds

    if privacy_mode == "cloud_required" or not spec.browser_supported:
        reason = (
            "Routed to isolated cloud worker per workspace persistence preference."
            if privacy_mode == "cloud_required"
            else f"{spec.label} requires server-side worker engines."
        )
        return ProcessingRouteDecision(
            operation=operation,
            selected_engine="cloud",
            browser_eligible=browser_eligible,
            cloud_eligible=spec.cloud_supported,
            reason=reason,
            fallback_engine="browser" if browser_eligible else None,
            limits=limits,
        )

    if is_encrypted:
        return ProcessingRouteDecision(
            operation=operation,
            selected_engine="cloud",
            browser_eligible=False,
            cloud_eligible=spec.cloud_supported,
            reason="Encrypted PDFs require cloud validation and explicit unlock handling.",
            fallback_engine=None,
            limits=limits,
        )

    if not within_browser_bounds:
        reasons: list[str] = []
        if total_bytes > BROWSER_MAX_BYTES:
            reasons.append("file size exceeds browser safety threshold (25 MiB)")
        if page_count > BROWSER_MAX_PAGES:
            reasons.append("page count exceeds browser limit (60 pages)")
        if file_count > BROWSER_MAX_MERGE_FILES:
            reasons.append("file batch exceeds browser merge threshold (5 files)")
        if low_device_memory:
            reasons.append("device reports constrained RAM (< 2 GB)")
        detail = "; ".join(reasons) or "resource bounds require worker isolation"
        return ProcessingRouteDecision(
            operation=operation,
            selected_engine="cloud",
            browser_eligible=False,
            cloud_eligible=spec.cloud_supported,
            reason=f"Routed to isolated cloud worker because {detail}.",
            fallback_engine=None,
            limits=limits,
        )

    return ProcessingRouteDecision(
        operation=operation,
        selected_engine="browser",
        browser_eligible=True,
        cloud_eligible=spec.cloud_supported,
        reason=(
            "Eligible for fast in-browser execution via pdf-lib (<= 25 MiB and <= 60 pages); "
            "cloud worker execution is also available for workspace job history."
        ),
        fallback_engine="cloud",
        limits=limits,
    )
