"""Pure PDF compare (text + visual diff), deterministic QA health checks & extractive summary."""

import html
import io
import re
from collections import Counter
from pathlib import Path
from typing import Any

import diff_match_patch as dmp_module
import pdfplumber
import pikepdf
import pypdfium2 as pdfium
from PIL import Image, ImageChops, ImageStat
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer
from reportlab.platypus import Image as RLImage

from app.engines.pdf.operations import GeneratedArtifact, _open_unencrypted_reader, make_artifact

_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CURRENCY_RE = re.compile(r"(?:USD|INR|EUR|GBP|\$|₹|€|£)\s?[0-9][0-9,]*(?:\.[0-9]{2})?")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "this",
        "with",
        "from",
        "have",
        "were",
        "been",
        "are",
        "was",
        "will",
        "shall",
        "into",
        "your",
        "our",
        "page",
        "document",
        "which",
        "their",
        "about",
        "there",
        "also",
        "more",
        "than",
        "each",
        "such",
    }
)


class PDFCompareAndQAService:
    """Stateless PDF comparison, QA link/DPI/health audit, and extractive summary engine."""

    @staticmethod
    def compare_pdfs(
        left_data: bytes,
        right_data: bytes,
        *,
        output_filename: str = "comparison_report.pdf",
        max_pages: int = 200,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        left_reader = _open_unencrypted_reader(left_data, max_pages=max_pages)
        right_reader = _open_unencrypted_reader(right_data, max_pages=max_pages)
        left_count = len(left_reader.pages)
        right_count = len(right_reader.pages)
        total_compare = max(left_count, right_count)

        dmp = dmp_module.diff_match_patch()
        left_doc = pdfium.PdfDocument(left_data)
        right_doc = pdfium.PdfDocument(right_data)

        per_page_reports: list[dict[str, Any]] = []
        changed_pages: list[int] = []
        identical_pages: list[int] = []

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "CmpTitle", parent=styles["Heading1"], fontSize=15, spaceAfter=6
        )
        h2_style = ParagraphStyle(
            "CmpH2", parent=styles["Heading2"], fontSize=12, spaceBefore=8, spaceAfter=4
        )
        body_style = ParagraphStyle(
            "CmpBody", parent=styles["Normal"], fontSize=9.5, leading=13, spaceAfter=4
        )
        added_style = ParagraphStyle(
            "CmpAdd",
            parent=body_style,
            textColor=colors.HexColor("#166534"),
            backColor=colors.HexColor("#DCFCE7"),
        )
        del_style = ParagraphStyle(
            "CmpDel",
            parent=body_style,
            textColor=colors.HexColor("#991B1B"),
            backColor=colors.HexColor("#FEE2E2"),
        )

        flowables: list[Flowable] = [
            Paragraph("PDFOLIR Document Comparison Report", title_style),
            Paragraph(
                f"Baseline document: {left_count} page(s) | "
                f"Revised document: {right_count} page(s)",
                body_style,
            ),
            Spacer(1, 8),
        ]

        try:
            with (
                pdfplumber.open(io.BytesIO(left_data)) as lp,
                pdfplumber.open(io.BytesIO(right_data)) as rp,
            ):
                for page_idx in range(total_compare):
                    page_num = page_idx + 1
                    l_text = (
                        (lp.pages[page_idx].extract_text() or "")
                        if page_idx < len(lp.pages)
                        else ""
                    )
                    r_text = (
                        (rp.pages[page_idx].extract_text() or "")
                        if page_idx < len(rp.pages)
                        else ""
                    )

                    diffs = dmp.diff_main(l_text, r_text)
                    dmp.diff_cleanupSemantic(diffs)
                    added_chars = sum(len(chunk) for op, chunk in diffs if op == 1)
                    removed_chars = sum(len(chunk) for op, chunk in diffs if op == -1)

                    visual_diff_ratio = 0.0
                    diff_preview_png: bytes | None = None
                    if page_idx < len(left_doc) and page_idx < len(right_doc):
                        lp_obj = left_doc[page_idx]
                        rp_obj = right_doc[page_idx]
                        l_img = lp_obj.render(scale=1.0).to_pil().convert("RGB")
                        r_img = rp_obj.render(scale=1.0).to_pil().convert("RGB")
                        lp_obj.close()
                        rp_obj.close()

                        if l_img.size != r_img.size:
                            r_img = r_img.resize(l_img.size, Image.Resampling.BILINEAR)
                        diff_img = ImageChops.difference(l_img, r_img)
                        stat = ImageStat.Stat(diff_img)
                        mean_channel = sum(stat.mean) / (3.0 * 255.0)
                        visual_diff_ratio = round(mean_channel * 100.0, 2)

                        if visual_diff_ratio > 0.05 or added_chars > 0 or removed_chars > 0:
                            tint = Image.new("RGB", r_img.size, (139, 92, 246))
                            overlay = Image.blend(r_img, tint, 0.15)
                            mask = diff_img.convert("L").point(lambda v: 255 if v > 18 else 0)
                            highlight_layer = Image.new("RGB", r_img.size, (239, 68, 68))
                            overlay.paste(highlight_layer, mask=mask)
                            png_buf = io.BytesIO()
                            overlay.save(png_buf, format="PNG")
                            diff_preview_png = png_buf.getvalue()
                    else:
                        visual_diff_ratio = 100.0

                    has_change = added_chars > 0 or removed_chars > 0 or visual_diff_ratio > 0.05
                    if has_change:
                        changed_pages.append(page_num)
                    else:
                        identical_pages.append(page_num)

                    structured_hunks: list[dict[str, str]] = []
                    for op, chunk in diffs[:160]:
                        op_code = "add" if op == 1 else ("del" if op == -1 else "eq")
                        structured_hunks.append({"op": op_code, "text": chunk[:600]})

                    per_page_reports.append(
                        {
                            "page_number": page_num,
                            "changed": has_change,
                            "added_chars": added_chars,
                            "removed_chars": removed_chars,
                            "visual_diff_percent": visual_diff_ratio,
                            "hunks": structured_hunks,
                        }
                    )

                    flowables.append(Paragraph(f"Page {page_num}", h2_style))
                    if not has_change:
                        flowables.append(
                            Paragraph("Identical page content (0 text or pixel delta).", body_style)
                        )
                    else:
                        flowables.append(
                            Paragraph(
                                f"Added chars: {added_chars} | Removed chars: {removed_chars} | "
                                f"Visual pixel delta: {visual_diff_ratio}%",
                                body_style,
                            )
                        )
                        for op, chunk in diffs[:30]:
                            snippet = chunk.strip()
                            if not snippet:
                                continue
                            safe_snip = html.escape(snippet[:500])
                            if op == 1:
                                flowables.append(Paragraph(f"+ {safe_snip}", added_style))
                            elif op == -1:
                                flowables.append(Paragraph(f"- {safe_snip}", del_style))

                        if diff_preview_png is not None and page_idx < 15:
                            flowables.append(Spacer(1, 4))
                            flowables.append(
                                RLImage(
                                    io.BytesIO(diff_preview_png),
                                    width=360,
                                    height=460,
                                    kind="proportional",
                                )
                            )
                            flowables.append(Spacer(1, 6))
        finally:
            left_doc.close()
            right_doc.close()

        out_buf = io.BytesIO()
        doc = SimpleDocTemplate(
            out_buf,
            pagesize=A4,
            leftMargin=40,
            rightMargin=40,
            topMargin=42,
            bottomMargin=42,
            title="PDF Comparison Report",
        )
        doc.build(flowables)
        report_bytes = out_buf.getvalue()
        report_reader = _open_unencrypted_reader(report_bytes, max_pages=1000)

        stem = Path(output_filename).stem or "comparison_report"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=report_bytes,
                page_count=len(report_reader.pages),
            ),
            {
                "left_page_count": left_count,
                "right_page_count": right_count,
                "changed_pages": changed_pages,
                "identical_pages": identical_pages,
                "total_changed_pages": len(changed_pages),
                "pages": per_page_reports[:50],
            },
        )

    @staticmethod
    def inspect_pdf_health(
        data: bytes,
        *,
        max_pages: int = 500,
    ) -> dict[str, Any]:
        """Run deterministic PDF QA score, security audit, DPI check, and link inspection."""
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        score = 100
        findings: list[dict[str, str]] = []
        links_found: list[str] = []
        suspicious_links: list[str] = []
        low_dpi_images = 0
        total_images = 0

        with pikepdf.open(io.BytesIO(data), suppress_warnings=True) as pdf:
            qpdf_warnings = pdf.get_warnings()
            if qpdf_warnings:
                score -= min(20, len(qpdf_warnings) * 5)
                findings.append(
                    {
                        "severity": "warning",
                        "category": "structure",
                        "message": f"{len(qpdf_warnings)} structural parser warning(s) detected.",
                    }
                )
            root = pdf.Root
            names_obj = root.get("/Names")
            has_js = bool(
                "/OpenAction" in root
                or "/AA" in root
                or (isinstance(names_obj, pikepdf.Dictionary) and "/JavaScript" in names_obj)
            )
            if has_js:
                score -= 25
                findings.append(
                    {
                        "severity": "critical",
                        "category": "security",
                        "message": "Active JavaScript or OpenAction trigger found inside PDF.",
                    }
                )

            for p_num, page in enumerate(pdf.pages, start=1):
                annots = page.obj.get("/Annots")
                if isinstance(annots, pikepdf.Array):
                    for annot in annots:
                        action = annot.get("/A")
                        if isinstance(action, pikepdf.Dictionary):
                            uri_val = action.get("/URI")
                            if uri_val is not None:
                                uri_str = str(uri_val)
                                links_found.append(uri_str)
                                if uri_str.lower().startswith(("javascript:", "file:", "data:")):
                                    suspicious_links.append(uri_str)
                                    score -= 15
                                    findings.append(
                                        {
                                            "severity": "critical",
                                            "category": "links",
                                            "message": (
                                                f"Suspicious non-HTTP URI on page {p_num}."
                                            ),
                                        }
                                    )
                resources = page.obj.get("/Resources")
                if isinstance(resources, pikepdf.Dictionary):
                    xobjs = resources.get("/XObject")
                    if isinstance(xobjs, pikepdf.Dictionary):
                        for obj in xobjs.values():
                            if (
                                isinstance(obj, pikepdf.Stream)
                                and str(obj.get("/Subtype", "")) == "/Image"
                            ):
                                total_images += 1
                                img_w = int(obj.get("/Width", 0))
                                if 0 < img_w < 300:
                                    low_dpi_images += 1

        if low_dpi_images > 0:
            score -= min(15, low_dpi_images * 3)
            findings.append(
                {
                    "severity": "warning",
                    "category": "print_quality",
                    "message": (
                        f"{low_dpi_images} low-resolution image(s) (<300px wide) detected."
                    ),
                }
            )

        dimensions = {
            (round(float(p.mediabox.width), 1), round(float(p.mediabox.height), 1))
            for p in reader.pages
        }
        if len(dimensions) > 1:
            score -= 5
            findings.append(
                {
                    "severity": "info",
                    "category": "layout",
                    "message": f"Mixed page dimensions found ({len(dimensions)} distinct sizes).",
                }
            )

        sample_pages = reader.pages[: min(20, page_count)]
        extracted_text = "\n".join((p.extract_text() or "") for p in sample_pages)
        for match in _URL_RE.findall(extracted_text):
            links_found.append(match)
        if len(extracted_text.strip()) < 20 and total_images > 0:
            findings.append(
                {
                    "severity": "info",
                    "category": "accessibility",
                    "message": "Pages appear scanned with little text; consider running OCR.",
                }
            )

        return {
            "health_score": max(0, min(100, score)),
            "page_count": page_count,
            "byte_size": len(data),
            "total_embedded_images": total_images,
            "low_resolution_images": low_dpi_images,
            "unique_links_count": len(set(links_found)),
            "suspicious_links_count": len(suspicious_links),
            "distinct_page_sizes": len(dimensions),
            "findings": findings,
        }

    @staticmethod
    def extract_intelligence(
        data: bytes,
        *,
        max_sentences: int = 7,
        max_pages: int = 200,
    ) -> dict[str, Any]:
        """Deterministic extractive summary and structured entity extractor."""
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)

        full_text_parts: list[str] = []
        with pdfplumber.open(io.BytesIO(data)) as plumber_pdf:
            for page in plumber_pdf.pages:
                txt = (page.extract_text() or "").strip()
                if txt:
                    full_text_parts.append(txt)

        combined_text = "\n".join(full_text_parts)
        words = re.findall(r"[A-Za-z][A-Za-z0-9'-]{2,}", combined_text.lower())
        word_freq = Counter(w for w in words if w not in _STOPWORDS)

        raw_sentences = [
            s.strip()
            for s in _SENTENCE_SPLIT_RE.split(re.sub(r"\s+", " ", combined_text))
            if len(s.strip()) >= 25
        ]
        scored_sentences: list[tuple[float, int, str]] = []
        for idx, sent in enumerate(raw_sentences):
            tokens = re.findall(r"[A-Za-z][A-Za-z0-9'-]{2,}", sent.lower())
            if not tokens:
                continue
            tf_score = sum(word_freq.get(tok, 0) for tok in tokens) / max(4, len(tokens))
            scored_sentences.append((tf_score, idx, sent))

        top_chosen = sorted(
            sorted(scored_sentences, key=lambda x: x[0], reverse=True)[:max_sentences],
            key=lambda x: x[1],
        )
        key_points = [item[2] for item in top_chosen]

        top_keywords = [kw for kw, _cnt in word_freq.most_common(12)]
        emails = sorted(set(_EMAIL_RE.findall(combined_text)))[:20]
        urls = sorted(set(_URL_RE.findall(combined_text)))[:25]
        amounts = sorted(set(_CURRENCY_RE.findall(combined_text)))[:25]

        return {
            "engine_used": "extractive-tf-local",
            "page_count": page_count,
            "word_count": len(words),
            "key_points": key_points,
            "top_keywords": top_keywords,
            "entities": {
                "emails": emails,
                "urls": urls,
                "monetary_amounts": amounts,
            },
        }

    @staticmethod
    def auto_fix_pdf_health(
        data: bytes,
        *,
        target_page_size: str = "keep",
        output_filename: str = "fixed_healthy.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Chain repair -> sanitize -> optional proportional page size normalization -> compress."""
        import pypdf

        from app.engines.pdf.optimize_repair import PDFOptimizeService
        from app.engines.pdf.security_ops import PDFSecurityService

        normalized_size = (target_page_size or "keep").strip().lower()
        if normalized_size not in {"keep", "a4", "letter"}:
            normalized_size = "keep"

        before_qa = PDFCompareAndQAService.inspect_pdf_health(data, max_pages=max_pages)
        actions_applied: list[str] = []

        repaired_art, repair_meta = PDFOptimizeService.repair_pdf(
            data, output_filename=output_filename, max_pages=max_pages
        )
        current_bytes = repaired_art.data
        if repair_meta.get("warnings_count", 0) > 0:
            actions_applied.append("repaired_xref_and_stream_structure")

        sanitized_art, sanitize_meta = PDFSecurityService.sanitize_pdf(
            current_bytes,
            strip_javascript=True,
            strip_embedded_files=True,
            strip_metadata=True,
            output_filename=output_filename,
            max_pages=max_pages,
        )
        current_bytes = sanitized_art.data
        if sanitize_meta.get("removed_features"):
            actions_applied.append("stripped_active_scripts_and_metadata")

        if normalized_size in {"a4", "letter"}:
            target_w, target_h = (595.28, 841.89) if normalized_size == "a4" else (612.0, 792.0)
            src_reader = _open_unencrypted_reader(current_bytes, max_pages=max_pages)
            norm_writer = pypdf.PdfWriter()
            for src_page in src_reader.pages:
                src_w = max(1.0, float(src_page.mediabox.width))
                src_h = max(1.0, float(src_page.mediabox.height))
                scale = min(target_w / src_w, target_h / src_h)
                tx = (target_w - src_w * scale) / 2.0
                ty = (target_h - src_h * scale) / 2.0
                blank = norm_writer.add_blank_page(width=target_w, height=target_h)
                blank.merge_transformed_page(
                    src_page,
                    pypdf.Transformation().scale(scale, scale).translate(tx, ty),
                )
            norm_buf = io.BytesIO()
            norm_writer.write(norm_buf)
            current_bytes = norm_buf.getvalue()
            actions_applied.append(f"normalized_pages_to_{normalized_size}")

        compressed_art, compress_meta = PDFOptimizeService.compress_pdf(
            current_bytes,
            level="balanced",
            output_filename=output_filename,
            max_pages=max_pages,
        )
        final_bytes = compressed_art.data
        if compress_meta.get("saved_bytes", 0) > 0:
            actions_applied.append(f"compressed_saved_{compress_meta['saved_percent']}_percent")

        if not actions_applied:
            actions_applied.append("verified_and_rebuilt_clean_pdf")

        after_qa = PDFCompareAndQAService.inspect_pdf_health(final_bytes, max_pages=max_pages)
        stem = Path(output_filename).stem or "fixed_healthy"
        artifact = make_artifact(
            filename=f"{stem}.pdf",
            mime_type="application/pdf",
            data=final_bytes,
            page_count=after_qa["page_count"],
        )
        return (
            artifact,
            {
                "before_score": before_qa["health_score"],
                "after_score": after_qa["health_score"],
                "score_delta": after_qa["health_score"] - before_qa["health_score"],
                "target_page_size": normalized_size,
                "actions_applied": actions_applied,
                "before_bytes": len(data),
                "after_bytes": len(final_bytes),
                "before_qa": before_qa,
                "after_qa": after_qa,
            },
        )
