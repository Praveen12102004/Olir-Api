"""Comprehensive unit tests for Phase A/B/C pure PDF engines & SSRF safety."""

import io
import zipfile
from unittest.mock import patch

import openpyxl
import pikepdf
import pptx
import pypdf
import pytest
from docx import Document as DocxDocument
from PIL import Image
from reportlab.pdfgen import canvas

from app.core.exceptions import BadRequestError, ServiceUnavailableError
from app.engines.pdf.compare_and_qa import PDFCompareAndQAService
from app.engines.pdf.convert_ops import PDFConvertService, validate_safe_public_url
from app.engines.pdf.forms_and_sign import PDFFormsAndSignService
from app.engines.pdf.optimize_repair import PDFOptimizeService
from app.engines.pdf.security_ops import PDFSecurityService


def _build_text_pdf(pages: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    for text in pages:
        c.setFont("Helvetica", 12)
        for line_idx, line in enumerate(text.splitlines()):
            c.drawString(50, 740 - line_idx * 18, line)
        c.showPage()
    c.save()
    return buf.getvalue()


def test_protect_and_unlock_pdf_roundtrip() -> None:
    src = _build_text_pdf(["Confidential Quarter Results 2026"])
    protected, meta = PDFSecurityService.protect_pdf(
        src,
        user_password="Secret123!",
        allow_printing=True,
        allow_copying=False,
    )
    assert meta["algorithm"] == "AES-256"
    assert meta["page_count"] == 1

    enc_reader = pypdf.PdfReader(io.BytesIO(protected.data))
    assert enc_reader.is_encrypted is True

    with pytest.raises(BadRequestError):
        PDFSecurityService.unlock_pdf(protected.data, password="WrongPassword")

    unlocked, unlock_meta = PDFSecurityService.unlock_pdf(protected.data, password="Secret123!")
    assert unlock_meta["was_encrypted"] is True
    dec_reader = pypdf.PdfReader(io.BytesIO(unlocked.data))
    assert dec_reader.is_encrypted is False
    assert "Confidential" in (dec_reader.pages[0].extract_text() or "")


def test_sanitize_and_true_destructive_redaction() -> None:
    src = _build_text_pdf(["Customer SSN 123-45-6789 approved invoice total USD 420.00"])
    with pikepdf.open(io.BytesIO(src)) as pdf:
        pdf.Root["/OpenAction"] = pikepdf.Dictionary({"/S": pikepdf.Name.JavaScript})
        pdf.docinfo["/Author"] = "HiddenEmployee"
        raw_buf = io.BytesIO()
        pdf.save(raw_buf)
        tainted_pdf = raw_buf.getvalue()

    sanitized, s_meta = PDFSecurityService.sanitize_pdf(tainted_pdf)
    assert "root_open_action" in s_meta["removed_features"]
    with pikepdf.open(io.BytesIO(sanitized.data)) as clean_pdf:
        assert "/OpenAction" not in clean_pdf.Root
        assert "/Info" not in clean_pdf.trailer

    redacted, r_meta = PDFSecurityService.redact_pdf(
        src,
        terms=["123-45-6789"],
        wipe_metadata=True,
    )
    assert r_meta["destructive_redaction"] is True
    assert r_meta["matched_words_count"] >= 1
    assert b"123-45-6789" not in redacted.data
    red_reader = pypdf.PdfReader(io.BytesIO(redacted.data))
    assert "123-45-6789" not in (red_reader.pages[0].extract_text() or "")


def test_compress_and_repair_pdf() -> None:
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    img = Image.new("RGB", (1800, 1200), color=(90, 40, 180))
    from reportlab.lib.utils import ImageReader

    c.drawImage(ImageReader(img), 40, 40, width=400, height=280)
    c.drawString(50, 700, "Compressible Page")
    c.showPage()
    c.save()
    large_pdf = buf.getvalue()

    compressed, cmp_meta = PDFOptimizeService.compress_pdf(large_pdf, level="extreme")
    assert cmp_meta["compressed_bytes"] <= cmp_meta["original_bytes"]
    assert cmp_meta["page_count"] == 1

    corrupt_prefix_pdf = b"NOISE_HEADER_GARBAGE" + _build_text_pdf(["Salvaged Page One"])
    repaired, rep_meta = PDFOptimizeService.repair_pdf(corrupt_prefix_pdf)
    assert rep_meta["recovered_pages"] == 1
    assert repaired.data.startswith(b"%PDF-")


def test_bidirectional_office_and_structured_conversions() -> None:
    src = _build_text_pdf(["Invoice Alpha\nContact: billing@pdfolir.example\nTotal: $99.50"])

    docx_art, _ = PDFConvertService.pdf_to_docx(src)
    assert docx_art.filename.endswith(".docx")
    loaded_docx = DocxDocument(io.BytesIO(docx_art.data))
    assert any("Invoice Alpha" in p.text for p in loaded_docx.paragraphs)

    xlsx_art, _ = PDFConvertService.pdf_to_xlsx(src)
    assert xlsx_art.filename.endswith(".xlsx")
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_art.data))
    assert len(wb.sheetnames) >= 1
    wb.close()

    pptx_art, _ = PDFConvertService.pdf_to_pptx(src)
    assert pptx_art.filename.endswith(".pptx")
    prs = pptx.Presentation(io.BytesIO(pptx_art.data))
    assert len(prs.slides) == 1

    # Roundtrip Office -> PDF (LibreOffice if installed, python fallback otherwise)
    back_from_docx, office_meta = PDFConvertService.office_to_pdf(
        docx_art.data,
        source_format="docx",
    )
    assert back_from_docx.data.startswith(b"%PDF-")
    assert office_meta["page_count"] >= 1

    for fmt in ("html", "markdown", "csv", "json"):
        structured, _ = PDFConvertService.pdf_to_structured_text(src, target_format=fmt)
        assert len(structured.data) > 20

    img_art, _ = PDFConvertService.pdf_to_images(src, image_format="png")
    assert img_art.mime_type == "image/png"
    rebuilt_pdf, img_meta = PDFConvertService.images_to_pdf([img_art.data])
    assert img_meta["page_count"] == 1
    assert rebuilt_pdf.data.startswith(b"%PDF-")

    pdfa_art, pdfa_meta = PDFConvertService.pdf_to_pdfa(src)
    assert pdfa_meta["conformance_metadata"] == "PDF/A-2B"
    assert pdfa_art.page_count == 1

    multi_src = _build_text_pdf(["Page One", "Page Two"])
    zip_imgs, _ = PDFConvertService.pdf_to_images(multi_src, image_format="jpeg")
    assert zip_imgs.mime_type == "application/zip"
    with zipfile.ZipFile(io.BytesIO(zip_imgs.data)) as zf:
        assert len(zf.namelist()) == 2


def test_html_xss_strip_and_url_ssrf_protection() -> None:
    html_bytes = (
        b"<html><head><script>alert(1)</script></head>"
        b"<body><h1>Hello Clean</h1><p onclick='evil()'>Safe body</p></body></html>"
    )
    art, _ = PDFConvertService.markup_or_text_to_pdf(html_bytes, source_format="html")
    reader = pypdf.PdfReader(io.BytesIO(art.data))
    text = reader.pages[0].extract_text() or ""
    assert "Hello Clean" in text
    assert "alert(1)" not in text

    for blocked in (
        "http://127.0.0.1:8000/secret",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
    ):
        with pytest.raises(BadRequestError):
            validate_safe_public_url(blocked)


def test_ocr_missing_binary_fails_honestly() -> None:
    src = _build_text_pdf(["Scanned Test"])
    with (
        patch("app.engines.pdf.convert_ops.shutil.which", return_value=None),
        patch("app.engines.pdf.convert_ops._load_rapidocr_engine", return_value=None),
        patch("app.engines.pdf.convert_ops._extract_windows_winrt_ocr_lines", return_value=None),
    ):
        with pytest.raises(ServiceUnavailableError) as exc_info:
            PDFConvertService.ocr_pdf(src)
        assert exc_info.value.error_code == "OCR_ENGINE_UNAVAILABLE"


def test_rapidocr_page_words_and_searchable_pdf() -> None:
    from PIL import ImageDraw, ImageFont

    img = Image.new("RGB", (900, 280), "white")
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=24)
    draw.text((60, 50), "VAPT SECURITY REPORT", fill="black", font=font)
    draw.text((60, 140), "APRIL - 2024 EDITION", fill="black", font=font)
    img_buf = io.BytesIO()
    img.save(img_buf, format="PNG")

    # 1. Verify default host OCR (WinRT on Windows, RapidOCR elsewhere) recognizes fast & accurately
    fast_res = PDFConvertService.ocr_page_image_words(img_buf.getvalue())
    assert fast_res["line_count"] >= 2
    fast_joined = " ".join(str(line["text"]).upper() for line in fast_res["lines"])
    assert "SECURITY" in fast_joined or "REPORT" in fast_joined
    assert "2024" in fast_joined

    # 2. Explicitly verify RapidOCR fallback path cleanly even when WinRT returns None
    with patch("app.engines.pdf.convert_ops._extract_windows_winrt_ocr_lines", return_value=None):
        page_res = PDFConvertService.ocr_page_image_words(img_buf.getvalue())
    assert page_res["engine_used"] == "rapidocr-onnxruntime"
    assert page_res["line_count"] >= 2
    joined = " ".join(str(line["text"]).upper() for line in page_res["lines"])
    assert "VAPT" in joined or "SECURITY" in joined
    assert "APRIL" in joined or "2024" in joined
    for line in page_res["lines"]:
        assert 0.0 <= float(line["x"]) <= 1.0
        assert 0.0 <= float(line["y"]) <= 1.0
        assert 0.0 < float(line["width"]) <= 1.0

    # 3. Render image-only PDF (zero native text objects) and run ocr_pdf cleanly
    pdf_from_img_art, _ = PDFConvertService.images_to_pdf([img_buf.getvalue()])
    raw_reader = pypdf.PdfReader(io.BytesIO(pdf_from_img_art.data))
    assert (raw_reader.pages[0].extract_text() or "").strip() == ""

    with patch("app.engines.pdf.convert_ops.shutil.which", return_value=None):
        ocr_art, ocr_meta = PDFConvertService.ocr_pdf(pdf_from_img_art.data)
    assert ocr_meta["page_count"] == 1
    assert ocr_meta["recognized_lines"] >= 2
    ocr_reader = pypdf.PdfReader(io.BytesIO(ocr_art.data))
    extracted = (ocr_reader.pages[0].extract_text() or "").upper()
    assert "REPORT" in extracted or "SECURITY" in extracted or "2024" in extracted


def test_compare_qa_intelligence_and_sign() -> None:
    left = _build_text_pdf(["Contract v1 amount $1000 due Jan 10.\nSection A stable."])
    right = _build_text_pdf(["Contract v2 amount $1500 due Feb 15.\nSection A stable."])

    cmp_art, cmp_meta = PDFCompareAndQAService.compare_pdfs(left, right)
    assert cmp_meta["total_changed_pages"] == 1
    assert cmp_art.page_count is not None and cmp_art.page_count >= 1

    qa_report = PDFCompareAndQAService.inspect_pdf_health(left)
    assert 0 <= qa_report["health_score"] <= 100

    intel = PDFCompareAndQAService.extract_intelligence(
        _build_text_pdf(
            [
                "PDFOLIR Security Policy mandates strict isolation for untrusted files. "
                "Contact support@pdfolir.example regarding INR 5000 invoice records."
            ]
        )
    )
    assert intel["engine_used"] == "extractive-tf-local"
    assert "support@pdfolir.example" in intel["entities"]["emails"]

    signed_art, sign_meta = PDFFormsAndSignService.sign_pdf_simple(
        left,
        signer_name="Praveen Kumar",
        signer_email="praveen@pdfolir.example",
        reason="Partner approval",
    )
    assert signed_art.page_count == 2
    assert sign_meta["signature_mode"] == "visual_simple_esign_with_sha256_certificate"
    signed_reader = pypdf.PdfReader(io.BytesIO(signed_art.data))
    assert "Praveen Kumar" in (signed_reader.pages[1].extract_text() or "")
