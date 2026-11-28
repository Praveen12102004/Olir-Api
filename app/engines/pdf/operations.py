"""Pure PDF page manipulation, merge, split, and verification services."""

import hashlib
import io
import zipfile
from dataclasses import dataclass

import pypdf
from pypdf.errors import FileNotDecryptedError, PdfReadError

from app.core.constants import (
    DEFAULT_MAX_MERGE_FILES,
    DEFAULT_MAX_PDF_PAGES,
    PDF_MIME_TYPE,
    ZIP_MIME_TYPE,
)
from app.core.exceptions import (
    BadRequestError,
    PayloadTooLargeError,
    UnprocessableDocumentError,
)


@dataclass(frozen=True, slots=True)
class GeneratedArtifact:
    """In-memory output artifact descriptor returned by pure PDF services."""

    filename: str
    mime_type: str
    data: bytes
    page_count: int | None
    sha256_checksum: str


@dataclass(frozen=True, slots=True)
class PDFVerificationResult:
    """Structural integrity proof returned after parsing generated output bytes."""

    valid: bool
    page_count: int
    byte_size: int
    sha256_checksum: str


def _open_unencrypted_reader(
    data: bytes, *, max_pages: int = DEFAULT_MAX_PDF_PAGES
) -> pypdf.PdfReader:
    if not data or b"%PDF-" not in data[:1024]:
        raise UnprocessableDocumentError(
            "Input does not contain a valid PDF header.",
            code="PDF_INVALID_SIGNATURE",
        )
    try:
        reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
    except (PdfReadError, ValueError, TypeError, OverflowError, KeyError, OSError) as exc:
        raise UnprocessableDocumentError(
            "PDF could not be parsed cleanly.",
            code="PDF_CORRUPTED",
        ) from exc

    if getattr(reader, "is_encrypted", False):
        raise UnprocessableDocumentError(
            "Password-protected PDFs must be unlocked before organizing or merging.",
            code="PDF_ENCRYPTED_UNSUPPORTED",
        )

    try:
        total = len(reader.pages)
    except (PdfReadError, FileNotDecryptedError, ValueError, TypeError) as exc:
        raise UnprocessableDocumentError(
            "Unable to inspect PDF pages.",
            code="PDF_INVALID_PAGE_TREE",
        ) from exc

    if total <= 0:
        raise UnprocessableDocumentError("PDF contains zero pages.", code="PDF_ZERO_PAGES")
    if total > max_pages:
        raise PayloadTooLargeError(
            f"PDF has {total} pages, exceeding the limit of {max_pages} pages.",
            code="PDF_PAGE_LIMIT_EXCEEDED",
        )
    return reader


def _serialize_writer(writer: pypdf.PdfWriter) -> bytes:
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _make_pdf_artifact(filename: str, writer: pypdf.PdfWriter) -> GeneratedArtifact:
    payload = _serialize_writer(writer)
    verified = PDFVerificationService.verify_pdf_bytes(payload)
    return GeneratedArtifact(
        filename=filename,
        mime_type=PDF_MIME_TYPE,
        data=payload,
        page_count=verified.page_count,
        sha256_checksum=verified.sha256_checksum,
    )


def parse_page_ranges(range_specs: list[str], *, total_pages: int) -> list[list[int]]:
    """Parse human page ranges like ['1-3', '4', '5-6'] into validated 1-based page groups."""
    if not range_specs:
        raise BadRequestError(
            "At least one page range must be supplied when splitting by ranges.",
            code="INVALID_PAGE_RANGES",
        )
    groups: list[list[int]] = []
    for raw_spec in range_specs:
        cleaned = raw_spec.strip()
        if not cleaned:
            raise BadRequestError("Empty page range entry is invalid.", code="INVALID_PAGE_RANGES")
        group_pages: list[int] = []
        for token in cleaned.split(","):
            part = token.strip()
            if not part:
                raise BadRequestError(
                    f"Malformed page token in '{raw_spec}'.",
                    code="INVALID_PAGE_RANGES",
                )
            if "-" in part:
                bounds = part.split("-", 1)
                if not bounds[0].isdigit() or not bounds[1].isdigit():
                    raise BadRequestError(
                        f"Invalid range '{part}'. Expected integers such as '1-3'.",
                        code="INVALID_PAGE_RANGES",
                    )
                start_p = int(bounds[0])
                end_p = int(bounds[1])
                if start_p < 1 or end_p > total_pages or start_p > end_p:
                    raise BadRequestError(
                        f"Range '{part}' is out of bounds for 1..{total_pages}.",
                        code="PAGE_OUT_OF_RANGE",
                    )
                group_pages.extend(range(start_p, end_p + 1))
            else:
                if not part.isdigit():
                    raise BadRequestError(
                        f"Invalid page number '{part}'.",
                        code="INVALID_PAGE_RANGES",
                    )
                p_num = int(part)
                if p_num < 1 or p_num > total_pages:
                    raise BadRequestError(
                        f"Page {p_num} is out of bounds for 1..{total_pages}.",
                        code="PAGE_OUT_OF_RANGE",
                    )
                group_pages.append(p_num)
        if not group_pages:
            raise BadRequestError("Range group selected zero pages.", code="INVALID_PAGE_RANGES")
        groups.append(group_pages)
    return groups


def make_artifact(
    *,
    filename: str,
    mime_type: str,
    data: bytes,
    page_count: int | None = None,
) -> GeneratedArtifact:
    """Build a GeneratedArtifact with computed SHA-256 integrity digest."""
    return GeneratedArtifact(
        filename=filename,
        mime_type=mime_type,
        data=data,
        page_count=page_count,
        sha256_checksum=hashlib.sha256(data).hexdigest(),
    )


class PDFVerificationService:
    """Verifies generated output PDF integrity prior to persisting or marking jobs complete."""

    @staticmethod
    def verify_pdf_bytes(
        data: bytes,
        *,
        expected_page_count: int | None = None,
        expected_encrypted: bool = False,
        password: str | None = None,
    ) -> PDFVerificationResult:
        if not data or b"%PDF-" not in data[:1024]:
            raise UnprocessableDocumentError(
                "Generated output failed PDF header verification.",
                code="PDF_OUTPUT_VERIFICATION_FAILED",
            )
        try:
            reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
            if reader.is_encrypted:
                if not expected_encrypted or not password:
                    raise UnprocessableDocumentError(
                        "Generated PDF is unexpectedly encrypted.",
                        code="PDF_OUTPUT_VERIFICATION_FAILED",
                    )
                if reader.decrypt(password) == pypdf.PasswordType.NOT_DECRYPTED:
                    raise UnprocessableDocumentError(
                        "Generated encrypted PDF failed unlock verification.",
                        code="PDF_OUTPUT_VERIFICATION_FAILED",
                    )
            page_count = len(reader.pages)
        except UnprocessableDocumentError:
            raise
        except Exception as exc:
            raise UnprocessableDocumentError(
                "Generated output PDF failed structural verification.",
                code="PDF_OUTPUT_VERIFICATION_FAILED",
            ) from exc

        if page_count <= 0:
            raise UnprocessableDocumentError(
                "Generated output contains zero pages.",
                code="PDF_OUTPUT_VERIFICATION_FAILED",
            )
        if expected_page_count is not None and page_count != expected_page_count:
            raise UnprocessableDocumentError(
                "Generated output page count did not match operation expectation.",
                code="PDF_OUTPUT_VERIFICATION_FAILED",
            )

        return PDFVerificationResult(
            valid=True,
            page_count=page_count,
            byte_size=len(data),
            sha256_checksum=hashlib.sha256(data).hexdigest(),
        )


class PDFPageService:
    """Single-document page selection, delete, reorder, rotate, and extract operations."""

    @staticmethod
    def delete_pages(
        data: bytes,
        *,
        pages_to_delete: list[int],
        output_filename: str = "edited.pdf",
        max_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> GeneratedArtifact:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        total = len(reader.pages)
        delete_set = set(pages_to_delete)
        if not delete_set:
            raise BadRequestError(
                "Select at least one page to delete.", code="INVALID_PAGE_SELECTION"
            )
        for p in delete_set:
            if p < 1 or p > total:
                raise BadRequestError(
                    f"Page {p} is outside 1..{total}.",
                    code="PAGE_OUT_OF_RANGE",
                )
        kept_pages = [idx for idx in range(1, total + 1) if idx not in delete_set]
        if not kept_pages:
            raise BadRequestError(
                "Cannot delete every page in the document. At least one page must remain.",
                code="CANNOT_DELETE_ALL_PAGES",
            )

        writer = pypdf.PdfWriter()
        for page_num in kept_pages:
            writer.add_page(reader.pages[page_num - 1])
        artifact = _make_pdf_artifact(output_filename, writer)
        if artifact.page_count != len(kept_pages):
            raise UnprocessableDocumentError("Delete output page count mismatch.")
        return artifact

    @staticmethod
    def reorder_pages(
        data: bytes,
        *,
        page_order: list[int],
        output_filename: str = "reordered.pdf",
        max_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> GeneratedArtifact:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        total = len(reader.pages)
        if len(page_order) != total or set(page_order) != set(range(1, total + 1)):
            raise BadRequestError(
                f"page_order must contain every page from 1 to {total} exactly once.",
                code="INVALID_PAGE_ORDER",
            )

        writer = pypdf.PdfWriter()
        for page_num in page_order:
            writer.add_page(reader.pages[page_num - 1])
        artifact = _make_pdf_artifact(output_filename, writer)
        if artifact.page_count != total:
            raise UnprocessableDocumentError("Reorder output page count mismatch.")
        return artifact

    @staticmethod
    def rotate_pages(
        data: bytes,
        *,
        page_rotations: dict[int, int] | None = None,
        rotate_all_degrees: int | None = None,
        output_filename: str = "rotated.pdf",
        max_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> GeneratedArtifact:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        total = len(reader.pages)
        allowed_angles = {0, 90, 180, 270, -90, -180, -270}

        if rotate_all_degrees is None and not page_rotations:
            raise BadRequestError(
                "Specify rotate_all_degrees or per-page page_rotations.",
                code="INVALID_ROTATION_PARAMS",
            )
        if rotate_all_degrees is not None and rotate_all_degrees not in allowed_angles:
            raise BadRequestError(
                "Rotation angle must be a multiple of 90 degrees (-270..270).",
                code="INVALID_ROTATION_ANGLE",
            )

        per_page = page_rotations or {}
        for page_num, angle in per_page.items():
            if page_num < 1 or page_num > total:
                raise BadRequestError(
                    f"Page {page_num} is outside 1..{total}.",
                    code="PAGE_OUT_OF_RANGE",
                )
            if angle not in allowed_angles:
                raise BadRequestError(
                    f"Invalid rotation angle {angle} for page {page_num}.",
                    code="INVALID_ROTATION_ANGLE",
                )

        writer = pypdf.PdfWriter()
        for page_num in range(1, total + 1):
            page = reader.pages[page_num - 1]
            delta = per_page.get(page_num, rotate_all_degrees or 0)
            if delta % 360 != 0:
                page.rotate(delta)
            writer.add_page(page)

        artifact = _make_pdf_artifact(output_filename, writer)
        if artifact.page_count != total:
            raise UnprocessableDocumentError("Rotation output page count mismatch.")
        return artifact

    @staticmethod
    def extract_pages(
        data: bytes,
        *,
        pages: list[int],
        output_filename: str = "extracted.pdf",
        max_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> GeneratedArtifact:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        total = len(reader.pages)
        if not pages:
            raise BadRequestError(
                "Select at least one page to extract.", code="INVALID_PAGE_SELECTION"
            )
        for p in pages:
            if p < 1 or p > total:
                raise BadRequestError(
                    f"Page {p} is outside 1..{total}.",
                    code="PAGE_OUT_OF_RANGE",
                )

        writer = pypdf.PdfWriter()
        for page_num in pages:
            writer.add_page(reader.pages[page_num - 1])
        artifact = _make_pdf_artifact(output_filename, writer)
        if artifact.page_count != len(pages):
            raise UnprocessableDocumentError("Extract output page count mismatch.")
        return artifact


class PDFMergeService:
    """Combines multiple verified PDFs sequentially into one output PDF."""

    @staticmethod
    def merge_pdfs(
        inputs: list[bytes],
        *,
        output_filename: str = "merged.pdf",
        max_files: int = DEFAULT_MAX_MERGE_FILES,
        max_total_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> GeneratedArtifact:
        if len(inputs) < 2:
            raise BadRequestError(
                "Provide at least 2 PDF files to merge.", code="MERGE_TOO_FEW_FILES"
            )
        if len(inputs) > max_files:
            raise PayloadTooLargeError(
                f"Cannot merge more than {max_files} PDFs in a single job.",
                code="MERGE_TOO_MANY_FILES",
            )

        writer = pypdf.PdfWriter()
        cumulative_pages = 0
        for raw in inputs:
            reader = _open_unencrypted_reader(raw, max_pages=max_total_pages)
            cumulative_pages += len(reader.pages)
            if cumulative_pages > max_total_pages:
                raise PayloadTooLargeError(
                    f"Combined page count exceeds limit of {max_total_pages} pages.",
                    code="PDF_PAGE_LIMIT_EXCEEDED",
                )
            for page in reader.pages:
                writer.add_page(page)

        artifact = _make_pdf_artifact(output_filename, writer)
        if artifact.page_count != cumulative_pages:
            raise UnprocessableDocumentError("Merged output page count mismatch.")
        return artifact


class PDFSplitService:
    """Splits a PDF into individual pages or custom page ranges, plus optional ZIP bundle."""

    @staticmethod
    def split_pdf(
        data: bytes,
        *,
        mode: str,
        ranges: list[str] | None = None,
        output_prefix: str = "split",
        include_zip: bool = True,
        max_pages: int = DEFAULT_MAX_PDF_PAGES,
    ) -> list[GeneratedArtifact]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        total = len(reader.pages)
        safe_prefix = (output_prefix or "split").strip() or "split"
        if safe_prefix.lower().endswith(".pdf"):
            safe_prefix = safe_prefix[:-4] or "split"

        if mode == "individual":
            groups = [[idx] for idx in range(1, total + 1)]
        elif mode == "ranges":
            groups = parse_page_ranges(ranges or [], total_pages=total)
        else:
            raise BadRequestError(
                f"Unsupported split mode '{mode}'. Use 'individual' or 'ranges'.",
                code="INVALID_SPLIT_MODE",
            )

        artifacts: list[GeneratedArtifact] = []
        for idx, page_nums in enumerate(groups, start=1):
            writer = pypdf.PdfWriter()
            for p_num in page_nums:
                writer.add_page(reader.pages[p_num - 1])
            part_name = f"{safe_prefix}_part_{idx:03d}.pdf"
            artifacts.append(_make_pdf_artifact(part_name, writer))

        if include_zip and artifacts:
            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in artifacts:
                    zf.writestr(item.filename, item.data)
            zip_bytes = zip_buf.getvalue()
            artifacts.append(
                GeneratedArtifact(
                    filename=f"{safe_prefix}_all_parts.zip",
                    mime_type=ZIP_MIME_TYPE,
                    data=zip_bytes,
                    page_count=sum(a.page_count or 0 for a in artifacts),
                    sha256_checksum=hashlib.sha256(zip_bytes).hexdigest(),
                )
            )

        return artifacts
