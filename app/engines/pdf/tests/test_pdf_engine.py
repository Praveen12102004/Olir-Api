"""Comprehensive unit tests for PDF engines using authentic in-memory PDF byte fixtures."""

import io
import zipfile

import pypdf
import pytest

from app.core.constants import BROWSER_MAX_BYTES, BROWSER_MAX_PAGES
from app.core.exceptions import (
    BadRequestError,
    PayloadTooLargeError,
    UnprocessableDocumentError,
    UnsupportedMediaTypeError,
)
from app.engines.pdf import (
    PDFInspectionService,
    PDFMergeService,
    PDFPageService,
    PDFRenderingService,
    PDFSplitService,
    PDFValidationService,
    PDFVerificationService,
    evaluate_processing_route,
)


def _build_pdf_bytes(
    page_specs: list[tuple[float, float]],
    *,
    title: str | None = None,
    author: str | None = None,
    password: str | None = None,
) -> bytes:
    """Create a real multi-page PDF with distinct page dimensions and metadata."""
    writer = pypdf.PdfWriter()
    for width, height in page_specs:
        writer.add_blank_page(width=width, height=height)
    meta: dict[str, str] = {}
    if title:
        meta["/Title"] = title
    if author:
        meta["/Author"] = author
    if meta:
        writer.add_metadata(meta)
    if password:
        writer.encrypt(password)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_validation_rejects_empty_oversized_and_spoofed_files() -> None:
    with pytest.raises(UnsupportedMediaTypeError, match="empty"):
        PDFValidationService.validate_raw_bytes(b"")

    with pytest.raises(UnsupportedMediaTypeError, match="%PDF-"):
        PDFValidationService.validate_raw_bytes(b"Not a real PDF payload at all")

    with pytest.raises(PayloadTooLargeError, match="maximum allowed"):
        PDFValidationService.validate_raw_bytes(b"%PDF-1.7\n" + b"0" * 5000, max_upload_bytes=1024)


def test_inspection_extracts_page_boxes_metadata_and_encryption_flags() -> None:
    pdf_bytes = _build_pdf_bytes(
        [(612, 792), (842, 595), (400, 600)],
        title="Quarterly Invoice Pack",
        author="Praveen Kumar",
    )
    info = PDFInspectionService.inspect_bytes(pdf_bytes)

    assert info.page_count == 3
    assert info.is_encrypted is False
    assert info.has_javascript is False
    assert info.metadata["title"] == "Quarterly Invoice Pack"
    assert info.metadata["author"] == "Praveen Kumar"
    assert [(b.width_pt, b.height_pt) for b in info.page_boxes] == [
        (612.0, 792.0),
        (842.0, 595.0),
        (400.0, 600.0),
    ]

    encrypted_pdf = _build_pdf_bytes([(612, 792)], password="secret-password")
    enc_info = PDFInspectionService.inspect_bytes(encrypted_pdf)
    assert enc_info.is_encrypted is True
    assert enc_info.page_count == 0
    assert any("password-protected" in w.lower() for w in enc_info.warnings)


def test_inspection_rejects_corrupted_truncated_pdf() -> None:
    with pytest.raises(UnprocessableDocumentError, match="corrupted or truncated"):
        PDFInspectionService.inspect_bytes(b"%PDF-1.7\n%corrupt_garbage_stream_without_trailer")


def test_render_page_png_produces_bounded_valid_png() -> None:
    pdf_bytes = _build_pdf_bytes([(612, 792), (595, 842)])
    png = PDFRenderingService.render_page_png(pdf_bytes, page_number=2, target_width=200)

    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(png) > 100

    with pytest.raises(BadRequestError, match="exceeds document page count"):
        PDFRenderingService.render_page_png(pdf_bytes, page_number=5, target_width=200)


def test_page_delete_reorder_rotate_and_extract_roundtrips() -> None:
    pdf_bytes = _build_pdf_bytes([(300, 400), (500, 600), (700, 800), (900, 1000)])

    # Delete page 2 -> remaining pages 1, 3, 4 (widths 300, 700, 900)
    deleted = PDFPageService.delete_pages(pdf_bytes, pages_to_delete=[2])
    assert deleted.page_count == 3
    deleted_info = PDFInspectionService.inspect_bytes(deleted.data)
    assert [b.width_pt for b in deleted_info.page_boxes] == [300.0, 700.0, 900.0]

    with pytest.raises(BadRequestError, match="Cannot delete every page"):
        PDFPageService.delete_pages(pdf_bytes, pages_to_delete=[1, 2, 3, 4])

    # Reorder [4, 2, 1, 3]
    reordered = PDFPageService.reorder_pages(pdf_bytes, page_order=[4, 2, 1, 3])
    reordered_info = PDFInspectionService.inspect_bytes(reordered.data)
    assert [b.width_pt for b in reordered_info.page_boxes] == [900.0, 500.0, 300.0, 700.0]

    with pytest.raises(BadRequestError, match="exactly once"):
        PDFPageService.reorder_pages(pdf_bytes, page_order=[1, 1, 2, 3])

    # Rotate page 1 by 90 and page 3 by 180
    rotated = PDFPageService.rotate_pages(
        pdf_bytes,
        page_rotations={1: 90, 3: 180},
    )
    rotated_info = PDFInspectionService.inspect_bytes(rotated.data)
    assert [b.rotation for b in rotated_info.page_boxes] == [90, 0, 180, 0]

    # Extract [3, 1]
    extracted = PDFPageService.extract_pages(pdf_bytes, pages=[3, 1])
    extracted_info = PDFInspectionService.inspect_bytes(extracted.data)
    assert extracted_info.page_count == 2
    assert [b.width_pt for b in extracted_info.page_boxes] == [700.0, 300.0]


def test_merge_and_split_individual_ranges_and_zip() -> None:
    pdf_a = _build_pdf_bytes([(300, 400), (350, 450)])
    pdf_b = _build_pdf_bytes([(500, 600), (550, 650), (600, 700)])

    merged = PDFMergeService.merge_pdfs([pdf_a, pdf_b], output_filename="bundle.pdf")
    assert merged.page_count == 5
    PDFVerificationService.verify_pdf_bytes(merged.data, expected_page_count=5)

    # Split by custom ranges + ZIP
    split_arts = PDFSplitService.split_pdf(
        merged.data,
        mode="ranges",
        ranges=["1-2", "3,5"],
        output_prefix="custom",
        include_zip=True,
    )
    assert len(split_arts) == 3  # 2 PDFs + 1 ZIP
    assert split_arts[0].page_count == 2
    assert split_arts[1].page_count == 2
    assert split_arts[2].mime_type == "application/zip"

    with zipfile.ZipFile(io.BytesIO(split_arts[2].data)) as zf:
        names = zf.namelist()
        assert len(names) == 2
        part_one = PDFInspectionService.inspect_bytes(zf.read(names[0]))
        assert part_one.page_count == 2


def test_hybrid_processing_router_selects_browser_vs_cloud_safely() -> None:
    small_browser = evaluate_processing_route(
        operation="rotate_pages",
        total_bytes=2 * 1024 * 1024,
        page_count=10,
        file_count=1,
    )
    assert small_browser.selected_engine == "browser"
    assert small_browser.browser_eligible is True

    oversized_for_browser = evaluate_processing_route(
        operation="rotate_pages",
        total_bytes=BROWSER_MAX_BYTES + 1,
        page_count=10,
        file_count=1,
    )
    assert oversized_for_browser.selected_engine == "cloud"
    assert oversized_for_browser.browser_eligible is False

    many_pages = evaluate_processing_route(
        operation="split_pdf",
        total_bytes=1024 * 1024,
        page_count=BROWSER_MAX_PAGES + 1,
        file_count=1,
    )
    assert many_pages.selected_engine == "cloud"

    ocr_route = evaluate_processing_route(
        operation="ocr_pdf",
        total_bytes=500_000,
        page_count=3,
    )
    assert ocr_route.selected_engine == "cloud"
    assert ocr_route.cloud_eligible is True

    planned_translate = evaluate_processing_route(
        operation="ai_translate",
        total_bytes=500_000,
        page_count=3,
    )
    assert planned_translate.selected_engine == "cloud"
    assert planned_translate.cloud_eligible is False
