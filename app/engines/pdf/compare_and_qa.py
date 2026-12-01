"""Pure PDF compare (text + visual diff), deterministic QA health checks & extractive summary."""

import html
import io
import logging
import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

import diff_match_patch as dmp_module
import httpx
import pdfplumber
import pikepdf
import pypdfium2 as pdfium
from PIL import Image, ImageChops, ImageStat
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer
from reportlab.platypus import Image as RLImage

from app.core.exceptions import BadRequestError
from app.engines.pdf.operations import GeneratedArtifact, _open_unencrypted_reader, make_artifact

logger = logging.getLogger(__name__)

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

    @staticmethod
    def _extract_page_texts_with_ocr_fallback(
        data: bytes,
        *,
        max_pages: int,
        ocr_page_cap: int = 5,
    ) -> tuple[list[tuple[int, str]], bool]:
        """Extract text per page via pdfplumber, falling back to offline OCR for image scans."""
        _open_unencrypted_reader(data, max_pages=max_pages)
        pages_text: list[tuple[int, str]] = []
        with pdfplumber.open(io.BytesIO(data)) as plumber_pdf:
            for idx, p in enumerate(plumber_pdf.pages, start=1):
                pages_text.append((idx, (p.extract_text() or "").strip()))

        total_chars = sum(len(t) for _p, t in pages_text)
        used_ocr = False
        if total_chars < 40 and pages_text:
            try:
                from app.engines.pdf.convert_ops import PDFConvertService

                doc = pdfium.PdfDocument(data)
                try:
                    ocr_pages: list[tuple[int, str]] = []
                    for p_idx in range(min(len(doc), ocr_page_cap)):
                        p_obj = doc[p_idx]
                        pil_img = p_obj.render(scale=1.6).to_pil().convert("RGB")
                        p_obj.close()
                        png_buf = io.BytesIO()
                        pil_img.save(png_buf, format="PNG")
                        res = PDFConvertService.ocr_page_image_words(png_buf.getvalue())
                        joined = "\n".join(
                            str(line.get("text") or "") for line in res.get("lines", [])
                        )
                        ocr_pages.append((p_idx + 1, joined.strip()))
                        if joined.strip():
                            used_ocr = True
                    if used_ocr:
                        by_page = dict(pages_text)
                        for pg_no, txt in ocr_pages:
                            if txt:
                                by_page[pg_no] = txt
                        pages_text = sorted(by_page.items(), key=lambda x: x[0])
                finally:
                    doc.close()
            except Exception as exc:
                logger.debug("Optional OCR fallback skipped: %s", type(exc).__name__)
        return pages_text, used_ocr

    @staticmethod
    def chat_with_pdf(
        data: bytes,
        *,
        question: str,
        max_pages: int = 200,
    ) -> dict[str, Any]:
        """Cited local BM25 + entity Q&A assistant across PDF text and scanned OCR pages."""
        cleaned_q = " ".join(question.split()).strip()
        if len(cleaned_q) < 2 or len(cleaned_q) > 600:
            raise BadRequestError(
                "Question must be between 2 and 600 characters.",
                code="INVALID_CHAT_QUESTION",
            )

        pages_text, used_ocr = PDFCompareAndQAService._extract_page_texts_with_ocr_fallback(
            data, max_pages=max_pages
        )
        chunks: list[tuple[int, str]] = []
        for pg_no, txt in pages_text:
            if not txt:
                continue
            paras = [p.strip() for p in re.split(r"\n{2,}", txt) if len(p.strip()) >= 18]
            if not paras:
                paras = [txt]
            for para in paras:
                clean_p = re.sub(r"\s+", " ", para).strip()
                if len(clean_p) <= 460:
                    chunks.append((pg_no, clean_p))
                else:
                    for start in range(0, len(clean_p), 380):
                        slice_p = clean_p[start : start + 440].strip()
                        if len(slice_p) >= 24:
                            chunks.append((pg_no, slice_p))

        q_tokens = [
            tok
            for tok in re.findall(r"[a-z0-9]{2,}", cleaned_q.lower())
            if tok not in _STOPWORDS
        ]
        if not q_tokens:
            q_tokens = re.findall(r"[a-z0-9]+", cleaned_q.lower())

        doc_count = max(1, len(chunks))
        df: Counter[str] = Counter()
        chunk_tokens_list: list[list[str]] = []
        for _pg, ck in chunks:
            toks = re.findall(r"[a-z0-9]{2,}", ck.lower())
            chunk_tokens_list.append(toks)
            for unique_tok in set(toks):
                df[unique_tok] += 1

        avg_len = (
            sum(len(t) for t in chunk_tokens_list) / float(doc_count)
            if chunk_tokens_list
            else 1.0
        )
        q_lower = cleaned_q.lower()
        scored: list[tuple[float, int, str]] = []
        for idx, (pg_no, ck) in enumerate(chunks):
            toks = chunk_tokens_list[idx]
            tf = Counter(toks)
            score = 0.0
            for qt in q_tokens:
                freq = tf.get(qt, 0)
                if freq <= 0:
                    continue
                idf = math.log((doc_count - df[qt] + 0.5) / (df[qt] + 0.5) + 1.0)
                denom = freq + 1.2 * (1.0 - 0.75 + 0.75 * (len(toks) / max(1.0, avg_len)))
                score += idf * ((freq * 2.2) / max(0.01, denom))
            if len(cleaned_q) >= 6 and q_lower in ck.lower():
                score += 4.5
            if score > 0.0:
                scored.append((score, pg_no, ck))

        scored.sort(key=lambda item: item[0], reverse=True)
        top_hits = scored[:4]

        full_text = "\n".join(t for _pg, t in pages_text)
        extra_notes: list[str] = []
        if any(k in q_lower for k in ("email", "contact", "mail")):
            emails = sorted(set(_EMAIL_RE.findall(full_text)))[:10]
            if emails:
                extra_notes.append(f"Emails detected: {', '.join(emails)}")
        if any(
            k in q_lower
            for k in ("amount", "price", "cost", "fee", "total", "money", "rs", "$")
        ):
            amounts = sorted(set(_CURRENCY_RE.findall(full_text)))[:10]
            if amounts:
                extra_notes.append(f"Monetary values found: {', '.join(amounts)}")
        if any(k in q_lower for k in ("link", "url", "website")):
            urls = sorted(set(_URL_RE.findall(full_text)))[:8]
            if urls:
                extra_notes.append(f"Links found: {', '.join(urls)}")

        if top_hits:
            bullet_lines = [f"[Page {pg}] {excerpt}" for _s, pg, excerpt in top_hits]
            if extra_notes:
                bullet_lines.extend(extra_notes)
            answer = "\n\n".join(bullet_lines)
        elif extra_notes:
            answer = "\n\n".join(extra_notes)
        elif chunks:
            fallback = [f"[Page {pg}] {ck}" for pg, ck in chunks[:2]]
            answer = (
                f"No exact match found for '{cleaned_q}'. Closest opening excerpts:\n\n"
                + "\n\n".join(fallback)
            )
        else:
            answer = "This document appears empty or contains unrecognized image content."

        all_words = [
            w
            for w in re.findall(r"[A-Za-z][A-Za-z0-9]{3,}", full_text.lower())
            if w not in _STOPWORDS
        ]
        top_kws = [kw for kw, _c in Counter(all_words).most_common(4)]
        suggestions = [
            f"What does the document say about {kw}?" for kw in top_kws[:3]
        ] or [
            "Summarize the key points in this PDF",
            "List any dates, amounts, or contacts mentioned",
        ]

        return {
            "engine_used": "bm25-local-ocr" if used_ocr else "bm25-local-cited",
            "page_count": len(pages_text),
            "ocr_assisted": used_ocr,
            "answer": answer,
            "citations": [
                {"page": pg, "score": round(sc, 2), "excerpt": excerpt}
                for sc, pg, excerpt in top_hits
            ],
            "suggested_questions": suggestions,
        }

    @staticmethod
    def generate_study_questions(
        data: bytes,
        *,
        max_questions: int = 8,
        max_pages: int = 200,
    ) -> dict[str, Any]:
        """Generate grounded interactive MCQs and study flashcards directly from PDF clauses."""
        clamped = max(3, min(20, int(max_questions)))
        pages_text, used_ocr = PDFCompareAndQAService._extract_page_texts_with_ocr_fallback(
            data, max_pages=max_pages
        )

        sentence_entries: list[tuple[int, str]] = []
        term_pool: list[str] = []
        seen_terms: set[str] = set()

        for pg_no, txt in pages_text:
            clean = re.sub(r"\s+", " ", txt).strip()
            if not clean:
                continue
            for sent in _SENTENCE_SPLIT_RE.split(clean):
                s = sent.strip()
                if 35 <= len(s) <= 230 and any(c.isalpha() for c in s):
                    sentence_entries.append((pg_no, s))
            for cand in re.findall(r"\b(?:[A-Z][A-Za-z0-9-]{3,}|\d{4}|\d+(?:\.\d+)?%)\b", clean):
                low = cand.lower()
                if low not in _STOPWORDS and low not in seen_terms:
                    seen_terms.add(low)
                    term_pool.append(cand)

        if len(term_pool) < 6:
            all_words = re.findall(r"\b[A-Za-z]{5,}\b", " ".join(t for _p, t in pages_text))
            for w in all_words:
                if w.lower() not in _STOPWORDS and w.lower() not in seen_terms:
                    seen_terms.add(w.lower())
                    term_pool.append(w)

        questions: list[dict[str, Any]] = []
        flashcards: list[dict[str, Any]] = []

        for q_idx, (pg_no, sent) in enumerate(sentence_entries):
            if len(questions) >= clamped:
                break
            candidates = [
                t
                for t in term_pool
                if re.search(rf"\b{re.escape(t)}\b", sent) and len(t) >= 4
            ]
            if not candidates:
                continue
            answer_term = max(candidates, key=len)
            distractors = [
                t
                for t in term_pool
                if t.lower() != answer_term.lower()
                and t.lower() not in answer_term.lower()
                and answer_term.lower() not in t.lower()
            ][:3]
            if len(distractors) < 3:
                continue

            prompt_sent = re.sub(rf"\b{re.escape(answer_term)}\b", "_____", sent, count=1)
            options = list(distractors)
            correct_pos = q_idx % 4
            options.insert(correct_pos, answer_term)

            questions.append(
                {
                    "id": f"q-{len(questions) + 1}",
                    "type": "mcq",
                    "prompt": f"Fill in the key term from the document:\n\"{prompt_sent}\"",
                    "options": options,
                    "correct_index": correct_pos,
                    "answer": answer_term,
                    "explanation": f"Source (Page {pg_no}): {sent}",
                    "source_page": pg_no,
                }
            )
            flashcards.append(
                {
                    "id": f"fc-{len(flashcards) + 1}",
                    "front": f"Key concept on Page {pg_no} ({answer_term})",
                    "back": sent,
                    "source_page": pg_no,
                }
            )

        return {
            "engine_used": "study-quiz-local-ocr" if used_ocr else "study-quiz-local",
            "page_count": len(pages_text),
            "ocr_assisted": used_ocr,
            "question_count": len(questions),
            "questions": questions,
            "flashcards": flashcards,
        }

    @staticmethod
    def extract_translatable_segments(
        data: bytes,
        *,
        target_language: str = "es",
        max_pages: int = 60,
    ) -> dict[str, Any]:
        """Extract page paragraphs and optionally translate via configured LibreTranslate."""
        pages_text, used_ocr = PDFCompareAndQAService._extract_page_texts_with_ocr_fallback(
            data, max_pages=max_pages
        )
        segments: list[dict[str, Any]] = []
        for pg_no, txt in pages_text:
            clean = txt.strip()
            if not clean:
                continue
            paras = [
                re.sub(r"\s+", " ", p).strip()
                for p in re.split(r"\n{2,}", clean)
                if p.strip()
            ]
            segments.append({"page_number": pg_no, "paragraphs": paras[:30]})

        translate_endpoint = (os.getenv("PDFOLIR_TRANSLATE_API_URL") or "").strip()
        translated_pages: list[dict[str, Any]] = []
        engine_used = "segment-extractor-for-browser"
        if translate_endpoint and segments:
            try:
                with httpx.Client(timeout=15.0) as client:
                    for seg in segments[:20]:
                        joined = "\n\n".join(seg["paragraphs"])[:4500]
                        resp = client.post(
                            translate_endpoint,
                            json={"q": joined, "source": "auto", "target": target_language},
                        )
                        if resp.status_code == 200:
                            body = resp.json()
                            t_text = str(body.get("translatedText") or "").strip()
                            if t_text:
                                translated_pages.append(
                                    {"page_number": seg["page_number"], "translated_text": t_text}
                                )
                if translated_pages:
                    engine_used = "libretranslate-endpoint"
            except Exception:
                translated_pages = []

        return {
            "engine_used": engine_used,
            "target_language": target_language,
            "page_count": len(pages_text),
            "ocr_assisted": used_ocr,
            "pages": segments,
            "translated_pages": translated_pages,
        }
