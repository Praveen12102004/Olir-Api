"""Pure PDF signature validation, metadata extraction, and structural risk inspection."""

import hashlib
import io
import re
from dataclasses import dataclass
from typing import Any

import pypdf
from pypdf.errors import FileNotDecryptedError, PdfReadError

from app.core.constants import (
    DEFAULT_MAX_PDF_PAGES,
    DEFAULT_MAX_UPLOAD_BYTES,
    PDF_MAGIC_PREFIX,
)
from app.core.exceptions import (
    PayloadTooLargeError,
    UnprocessableDocumentError,
    UnsupportedMediaTypeError,
)

_MAX_META_LEN = 500
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_TOKEN_JS_RE = re.compile(rb"/(?:JavaScript|JS)\b")
_TOKEN_LAUNCH_RE = re.compile(rb"/Launch\b")
_TOKEN_OPEN_ACTION_RE = re.compile(rb"/OpenAction\b")
_TOKEN_EMBEDDED_RE = re.compile(rb"/EmbeddedFiles?\b")


@dataclass(frozen=True, slots=True)
class PageBoxInfo:
    """Normalized geometry and rotation metadata for a single PDF page."""

    page_number: int
    width_pt: float
    height_pt: float
    rotation: int


@dataclass(frozen=True, slots=True)
class PDFInspectionResult:
    """Validated structural and security summary produced by isolated PDF inspection."""

    byte_size: int
    sha256_checksum: str
    pdf_version: str | None
    page_count: int
    is_encrypted: bool
    has_javascript: bool
    has_launch_action: bool
    has_open_action: bool
    has_embedded_files: bool
    page_boxes: list[PageBoxInfo]
    metadata: dict[str, str]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize cleanly for isolated worker IPC JSON responses."""
        return {
            "byte_size": self.byte_size,
            "sha256_checksum": self.sha256_checksum,
            "pdf_version": self.pdf_version,
            "page_count": self.page_count,
            "is_encrypted": self.is_encrypted,
            "has_javascript": self.has_javascript,
            "has_launch_action": self.has_launch_action,
            "has_open_action": self.has_open_action,
            "has_embedded_files": self.has_embedded_files,
            "page_boxes": [
                {
                    "page_number": box.page_number,
                    "width_pt": box.width_pt,
                    "height_pt": box.height_pt,
                    "rotation": box.rotation,
                }
                for box in self.page_boxes
            ],
            "metadata": dict(self.metadata),
            "warnings": list(self.warnings),
        }


def _clean_text(value: object) -> str | None:
    if value is None:
        return None
    cleaned = _CONTROL_CHAR_RE.sub("", str(value)).strip()
    if not cleaned:
        return None
    return cleaned[:_MAX_META_LEN]


class PDFValidationService:
    """Validates raw PDF byte streams, signatures, and structural bounds."""

    @staticmethod
    def validate_raw_bytes(
        data: bytes,
        *,
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    ) -> None:
        """Perform pre-parser header, empty-file, and max-byte validation."""
        if not data:
            raise UnsupportedMediaTypeError(
                "Uploaded file is empty.",
                code="PDF_EMPTY_FILE",
            )
        if len(data) > max_upload_bytes:
            max_mib = round(max_upload_bytes / (1024 * 1024), 1)
            raise PayloadTooLargeError(
                f"File exceeds the maximum allowed upload size of {max_mib} MiB.",
                code="PDF_FILE_TOO_LARGE",
            )
        header_window = data[:1024]
        if PDF_MAGIC_PREFIX not in header_window:
            raise UnsupportedMediaTypeError(
                "File does not begin with a valid %PDF- signature.",
                code="PDF_INVALID_SIGNATURE",
            )


class PDFMetadataService:
    """Normalizes document info dictionaries safely without trusting arbitrary keys."""

    _KEY_MAP: dict[str, str] = {
        "/Author": "author",
        "/Creator": "creator",
        "/Producer": "producer",
        "/Subject": "subject",
        "/Keywords": "keywords",
        "/Title": "title",
    }

    @classmethod
    def extract_metadata(cls, reader: pypdf.PdfReader) -> dict[str, str]:
        """Extract sanitized text metadata from PdfReader without throwing on malformed dicts."""
        extracted: dict[str, str] = {}
        try:
            raw_meta = reader.metadata
        except (PdfReadError, FileNotDecryptedError, ValueError, KeyError, TypeError):
            return extracted
        if raw_meta is None:
            return extracted

        for pdf_key, normalized_key in cls._KEY_MAP.items():
            raw_val = raw_meta.get(pdf_key)
            cleaned = _clean_text(raw_val)
            if cleaned is not None:
                extracted[normalized_key] = cleaned
        return extracted


class PDFInspectionService:
    """Inspects PDF structure, page geometry, encryption, and active-content security markers."""

    @staticmethod
    def inspect_bytes(
        data: bytes,
        *,
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
        max_pdf_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> PDFInspectionResult:
        """Validate and inspect PDF structure; raises domain error on corrupt or non-PDF bytes."""
        PDFValidationService.validate_raw_bytes(data, max_upload_bytes=max_upload_bytes)
        checksum = hashlib.sha256(data).hexdigest()

        try:
            reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        except (PdfReadError, ValueError, TypeError, OverflowError, KeyError, OSError) as exc:
            raise UnprocessableDocumentError(
                "Unable to parse PDF structure. The file may be corrupted or truncated.",
                code="PDF_CORRUPTED",
            ) from exc

        pdf_version = _clean_text(getattr(reader, "pdf_header", None))
        is_encrypted = bool(getattr(reader, "is_encrypted", False))
        has_javascript = bool(_TOKEN_JS_RE.search(data))
        has_launch_action = bool(_TOKEN_LAUNCH_RE.search(data))
        has_open_action = bool(_TOKEN_OPEN_ACTION_RE.search(data))
        has_embedded_files = bool(_TOKEN_EMBEDDED_RE.search(data))

        warnings: list[str] = []
        if has_javascript:
            warnings.append(
                "Document contains PDF JavaScript markers; script execution is disabled."
            )
        if has_launch_action:
            warnings.append("Document contains external Launch action markers.")
        if has_embedded_files:
            warnings.append("Document contains embedded file streams.")

        if is_encrypted:
            warnings.append(
                "Document is password-protected; unlock support will arrive in a later milestone."
            )
            return PDFInspectionResult(
                byte_size=len(data),
                sha256_checksum=checksum,
                pdf_version=pdf_version,
                page_count=0,
                is_encrypted=True,
                has_javascript=has_javascript,
                has_launch_action=has_launch_action,
                has_open_action=has_open_action,
                has_embedded_files=has_embedded_files,
                page_boxes=[],
                metadata={},
                warnings=warnings,
            )

        try:
            total_pages = len(reader.pages)
        except (PdfReadError, FileNotDecryptedError, ValueError, TypeError, KeyError) as exc:
            raise UnprocessableDocumentError(
                "PDF page tree could not be read reliably.",
                code="PDF_INVALID_PAGE_TREE",
            ) from exc

        if total_pages <= 0:
            raise UnprocessableDocumentError(
                "PDF document contains zero readable pages.",
                code="PDF_ZERO_PAGES",
            )

        if total_pages > max_pdf_pages:
            raise PayloadTooLargeError(
                f"Document has {total_pages} pages, exceeding the safety cap of "
                f"{max_pdf_pages} pages.",
                code="PDF_PAGE_LIMIT_EXCEEDED",
            )

        page_boxes: list[PageBoxInfo] = []
        for idx, page in enumerate(reader.pages, start=1):
            try:
                mediabox = page.mediabox
                width_pt = round(float(mediabox.width), 2)
                height_pt = round(float(mediabox.height), 2)
                rotation = int(page.rotation or 0) % 360
            except (PdfReadError, ValueError, TypeError, AttributeError):
                width_pt = 612.0
                height_pt = 792.0
                rotation = 0
                warnings.append(f"Page {idx} geometry fell back to standard Letter dimensions.")
            page_boxes.append(
                PageBoxInfo(
                    page_number=idx,
                    width_pt=width_pt,
                    height_pt=height_pt,
                    rotation=rotation,
                )
            )

        metadata = PDFMetadataService.extract_metadata(reader)
        return PDFInspectionResult(
            byte_size=len(data),
            sha256_checksum=checksum,
            pdf_version=pdf_version,
            page_count=total_pages,
            is_encrypted=False,
            has_javascript=has_javascript,
            has_launch_action=has_launch_action,
            has_open_action=has_open_action,
            has_embedded_files=has_embedded_files,
            page_boxes=page_boxes,
            metadata=metadata,
            warnings=warnings,
        )
