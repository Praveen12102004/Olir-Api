"""Tests for extended formats, flatten, Target-KB fitter, smart clean, Safe-Send, & AI."""

import io
import zipfile

import pikepdf
import pypdf
import pytest
from app.core.exceptions import BadRequestError, UnprocessableDocumentError
from app.engines.pdf.compare_and_qa import PDFCompareAndQAService
from app.engines.pdf.convert_ops import PDFConvertService
from app.engines.pdf.optimize_repair import PDFOptimizeService
from app.engines.pdf.security_ops import PDFSecurityService
from PIL import Image, ImageDraw
from reportlab.pdfgen import canvas

pytestmark = pytest.mark.security


def _make_text_pdf(pages: list[list[str]], *, size: tuple[float, float] = (600.0, 800.0)) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=size)
    c.setAuthor("Private Metadata Author")
    for lines in pages:
        c.setFont("Helvetica", 11)
        for idx, line in enumerate(lines):
            c.drawString(48, size[1] - 60 - idx * 18, line)
        c.showPage()
    c.save()
    return buf.getvalue()


def _make_odf(content_xml: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        zf.writestr("content.xml", content_xml)
    return buf.getvalue()


def test_odt_ods_odp_conversions_produce_valid_pdfs() -> None:
    odt_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:body><office:text>"
        "<text:h>OpenDocument Heading</text:h>"
        "<text:p>Hello from LibreOffice Writer ODT converter.</text:p>"
        "</office:text></office:body></office:document-content>"
    )
    odt_art, odt_meta = PDFConvertService.office_to_pdf(_make_odf(odt_xml), source_format="odt")
    assert odt_art.data.startswith(b"%PDF-")
    assert odt_meta["source_format"] == "odt"
    odt_text = pypdf.PdfReader(io.BytesIO(odt_art.data)).pages[0].extract_text() or ""
    assert "OpenDocument Heading" in odt_text

    ods_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:body><office:spreadsheet>"
        '<table:table table:name="Sales"><table:table-row>'
        "<table:table-cell><text:p>Quarter</text:p></table:table-cell>"
        "<table:table-cell><text:p>Revenue</text:p></table:table-cell>"
        "</table:table-row></table:table>"
        "</office:spreadsheet></office:body></office:document-content>"
    )
    ods_art, _m = PDFConvertService.office_to_pdf(_make_odf(ods_xml), source_format="ods")
    assert "Sales" in (pypdf.PdfReader(io.BytesIO(ods_art.data)).pages[0].extract_text() or "")

    odp_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        "<office:body><office:presentation>"
        '<draw:page draw:name="IntroSlide"><draw:frame><draw:text-box>'
        "<text:p>Quarterly Roadmap Overview</text:p>"
        "</draw:text-box></draw:frame></draw:page>"
        "</office:presentation></office:body></office:document-content>"
    )
    odp_art, _m = PDFConvertService.office_to_pdf(_make_odf(odp_xml), source_format="odp")
    assert "IntroSlide" in (pypdf.PdfReader(io.BytesIO(odp_art.data)).pages[0].extract_text() or "")


def test_rtf_epub_pages_hwpx_and_zip_conversions() -> None:
    rtf_bytes = (
        rb"{\rtf1\ansi{\fonttbl\f0 Arial;}"
        rb"\f0 Clean RTF line one\par Second paragraph with em-dash \u8212? check.\par}"
    )
    rtf_art, _m = PDFConvertService.office_to_pdf(rtf_bytes, source_format="rtf")
    rtf_txt = pypdf.PdfReader(io.BytesIO(rtf_art.data)).pages[0].extract_text() or ""
    assert "Clean RTF line one" in rtf_txt
    assert "Arial" not in rtf_txt

    epub_buf = io.BytesIO()
    with zipfile.ZipFile(epub_buf, "w") as zf:
        zf.writestr("mimetype", "application/epub+zip")
        zf.writestr(
            "META-INF/container.xml",
            '<?xml version="1.0"?><container version="1.0" '
            'xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
            '<rootfiles><rootfile full-path="OEBPS/content.opf" '
            'media-type="application/oebps-package+xml"/></rootfiles></container>',
        )
        zf.writestr(
            "OEBPS/content.opf",
            '<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<metadata><dc:title>EPUB Handbook</dc:title></metadata>"
            '<manifest><item id="ch1" href="ch1.xhtml" '
            'media-type="application/xhtml+xml"/></manifest>'
            '<spine><itemref idref="ch1"/></spine></package>',
        )
        zf.writestr(
            "OEBPS/ch1.xhtml",
            "<html><body><h1>Chapter One</h1>"
            "<p>EPUB body paragraph works cleanly.</p></body></html>",
        )
    epub_art, _m = PDFConvertService.office_to_pdf(epub_buf.getvalue(), source_format="epub")
    epub_txt = pypdf.PdfReader(io.BytesIO(epub_art.data)).pages[0].extract_text() or ""
    assert "EPUB Handbook" in epub_txt
    assert "Chapter One" in epub_txt

    pages_buf = io.BytesIO()
    embedded_pdf = _make_text_pdf([["Embedded Apple Pages QuickLook Preview"]])
    with zipfile.ZipFile(pages_buf, "w") as zf:
        zf.writestr("QuickLook/Preview.pdf", embedded_pdf)
    pages_art, pages_meta = PDFConvertService.office_to_pdf(
        pages_buf.getvalue(), source_format="pages"
    )
    assert pages_meta["engine_used"] == "iwork-quicklook-preview-pdf"
    assert "Apple Pages QuickLook" in (
        pypdf.PdfReader(io.BytesIO(pages_art.data)).pages[0].extract_text() or ""
    )

    hwpx_buf = io.BytesIO()
    with zipfile.ZipFile(hwpx_buf, "w") as zf:
        zf.writestr(
            "Contents/section0.xml",
            '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
            'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">'
            "<hp:p><hp:run><hp:t>Hangul HWPX paragraph content</hp:t></hp:run></hp:p></hs:sec>",
        )
    hwpx_art, _m = PDFConvertService.office_to_pdf(hwpx_buf.getvalue(), source_format="hwpx")
    hwpx_txt = pypdf.PdfReader(io.BytesIO(hwpx_art.data)).pages[0].extract_text() or ""
    assert "Hangul HWPX" in hwpx_txt

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("notes.txt", "Plain notes inside zip archive.")
        zf.writestr("doc.pdf", _make_text_pdf([["Bundled PDF Page"]]))
    zip_art, zip_meta = PDFConvertService.zip_to_pdf(zip_buf.getvalue())
    assert zip_meta["converted_files"] == 2
    assert zip_art.page_count == 3

    evil_zip = io.BytesIO()
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", "bad")
    with pytest.raises(BadRequestError):
        PDFConvertService.zip_to_pdf(evil_zip.getvalue())

    drm_epub = io.BytesIO()
    with zipfile.ZipFile(drm_epub, "w") as zf:
        zf.writestr("META-INF/encryption.xml", "<encryption/>")
    with pytest.raises(UnprocessableDocumentError):
        PDFConvertService.office_to_pdf(drm_epub.getvalue(), source_format="epub")


def test_flatten_target_size_and_smart_clean_engines() -> None:
    pdf_with_annots = _make_text_pdf([["Page One Visible"], []])
    with pikepdf.open(io.BytesIO(pdf_with_annots)) as pdf:
        pdf.Root["/AcroForm"] = pikepdf.Dictionary(Fields=pikepdf.Array())
        buf = io.BytesIO()
        pdf.save(buf)
        dirty_pdf = buf.getvalue()

    flat_art, flat_meta = PDFOptimizeService.flatten_pdf(dirty_pdf, mode="forms")
    assert flat_meta["mode"] == "forms"
    with pikepdf.open(io.BytesIO(flat_art.data)) as clean:
        assert "/AcroForm" not in clean.Root

    # Test remove_blanks keeps page 1 and drops completely white page 2
    clean_art, clean_meta = PDFOptimizeService.smart_clean_and_booklet(
        [pdf_with_annots], action="remove_blanks"
    )
    assert clean_meta["original_pages"] == 2
    assert clean_meta["removed_pages"] == [2]
    assert clean_meta["kept_pages"] == 1
    assert len(pypdf.PdfReader(io.BytesIO(clean_art.data)).pages) == 1

    # Test duplex_collate weaves fronts + reversed backs cleanly
    fronts = _make_text_pdf([["Front 1"], ["Front 2"]])
    backs = _make_text_pdf([["Back 2 (Top after flip)"], ["Back 1 (Bottom after flip)"]])
    collated_art, col_meta = PDFOptimizeService.smart_clean_and_booklet(
        [fronts, backs], action="duplex_collate", reverse_backs=True
    )
    assert col_meta["total_pages"] == 4
    c_reader = pypdf.PdfReader(io.BytesIO(collated_art.data))
    assert "Back 1" in (c_reader.pages[1].extract_text() or "")
    assert "Back 2" in (c_reader.pages[3].extract_text() or "")

    # Test two_up_booklet reduces 4 pages -> 2 landscape sheets
    four_pages = _make_text_pdf([["P1"], ["P2"], ["P3"], ["P4"]])
    two_up_art, two_up_meta = PDFOptimizeService.smart_clean_and_booklet(
        [four_pages], action="two_up_booklet"
    )
    assert two_up_meta["sheet_pages"] == 2
    assert two_up_meta["paper_saved_percent"] == 50.0

    # Test Target-KB fitter compresses noisy image PDF under KB cap & normalizes to A4 portrait
    img = Image.new("RGB", (1400, 900), (245, 245, 245))
    draw = ImageDraw.Draw(img)
    for step in range(0, 1400, 12):
        draw.line([(step, 0), (1400 - step, 900)], fill=(step % 200, 40, 180), width=2)
    img_buf = io.BytesIO()
    img.save(img_buf, format="PDF")
    fitted_art, fit_meta = PDFOptimizeService.fit_target_size_pdf(
        img_buf.getvalue(),
        target_kb=80,
        normalize_a4_portrait=True,
        auto_rotate_landscape=True,
    )
    assert fit_meta["target_met"] is True
    assert len(fitted_art.data) <= 80 * 1024
    first_box = pypdf.PdfReader(io.BytesIO(fitted_art.data)).pages[0].mediabox
    assert round(float(first_box.width)) == 595
    assert round(float(first_box.height)) == 842


def test_safe_send_shield_and_local_ai_chat_and_quiz() -> None:
    doc_bytes = _make_text_pdf(
        [
            [
                "KYC Verification Agreement between Acme Logistics and John Mercer.",
                "Contact john.mercer@example.org or +1 415 555 0144 before 2027.",
                "Maximum annual compliance liability is capped at $250,000 USD under Section 4.",
                "All dispute notices require written arbitration in Singapore within 30 days.",
            ]
        ]
    )

    chat_res = PDFCompareAndQAService.chat_with_pdf(
        doc_bytes, question="What is the liability amount and arbitration location?"
    )
    assert chat_res["citations"]
    assert "Singapore" in chat_res["answer"]
    assert "$250,000" in chat_res["answer"]

    quiz_res = PDFCompareAndQAService.generate_study_questions(doc_bytes, max_questions=4)
    assert quiz_res["question_count"] >= 1
    first_q = quiz_res["questions"][0]
    assert len(first_q["options"]) == 4
    assert first_q["options"][first_q["correct_index"]] == first_q["answer"]

    seg_res = PDFCompareAndQAService.extract_translatable_segments(doc_bytes, target_language="es")
    assert seg_res["pages"]

    shield_art, shield_meta = PDFSecurityService.safe_send_shield(
        doc_bytes,
        recipient_purpose="Acme Bank KYC",
        scrub_pii=True,
        wipe_metadata=True,
        flatten=True,
    )
    assert "ACME BANK KYC" in shield_meta["watermark_text"]
    assert shield_meta["pii_scrubbed_matches"] >= 1
    assert shield_meta["flattened_immutable"] is True
    assert shield_art.data.startswith(b"%PDF-")
    with pikepdf.open(io.BytesIO(shield_art.data)) as locked:
        assert "/Metadata" not in locked.Root
