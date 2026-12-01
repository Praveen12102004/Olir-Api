"""Pure PDF optimization, compression, and structural repair engines."""

import io
import logging
from pathlib import Path
from typing import Any, Literal

import pikepdf
import pypdf
import pypdfium2 as pdfium
from PIL import Image
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas as reportlab_canvas

from app.core.exceptions import BadRequestError, UnprocessableDocumentError
from app.engines.pdf.operations import GeneratedArtifact, _open_unencrypted_reader, make_artifact

logger = logging.getLogger(__name__)

CompressionPreset = Literal["low", "balanced", "extreme"]

_PRESET_SETTINGS: dict[CompressionPreset, tuple[int, int]] = {
    "low": (88, 2200),
    "balanced": (70, 1400),
    "extreme": (48, 960),
}


def _recompress_embedded_images(
    pdf: pikepdf.Pdf,
    *,
    jpeg_quality: int,
    max_dim: int,
) -> int:
    """Safely recompress raster Image XObjects in-place when smaller, preserving RGB/L channels."""
    recompressed = 0
    seen_objgen: set[tuple[int, int]] = set()

    for page in pdf.pages:
        resources = page.obj.get("/Resources")
        if not isinstance(resources, pikepdf.Dictionary):
            continue
        xobjects = resources.get("/XObject")
        if not isinstance(xobjects, pikepdf.Dictionary):
            continue

        for name in list(xobjects.keys()):
            obj = xobjects[name]
            if not isinstance(obj, pikepdf.Stream):
                continue
            objgen = obj.objgen
            if objgen in seen_objgen:
                continue
            seen_objgen.add(objgen)

            if str(obj.get("/Subtype", "")) != "/Image":
                continue
            if "/SMask" in obj or "/Mask" in obj:
                continue

            try:
                raw_image = pikepdf.PdfImage(obj)
                pil_img = raw_image.as_pil_image()
            except Exception as exc:
                logger.debug("Skipped image XObject recompression: %s", type(exc).__name__)
                continue

            orig_raw_len = len(bytes(obj.read_raw_bytes()))
            if orig_raw_len < 8 * 1024:
                continue

            if pil_img.mode not in {"RGB", "L"}:
                if "A" in pil_img.mode:
                    continue
                pil_img = pil_img.convert("RGB")

            w, h = pil_img.size
            if max(w, h) > max_dim and max(w, h) > 0:
                ratio = max_dim / float(max(w, h))
                pil_img = pil_img.resize(
                    (max(1, int(w * ratio)), max(1, int(h * ratio))),
                    Image.Resampling.LANCZOS,
                )

            out_img_buf = io.BytesIO()
            pil_img.save(out_img_buf, format="JPEG", quality=jpeg_quality, optimize=True)
            compressed_bytes = out_img_buf.getvalue()
            if len(compressed_bytes) + 64 >= orig_raw_len:
                continue

            obj.write(
                compressed_bytes,
                filter=pikepdf.Name.DCTDecode,
                type_check=False,
            )
            obj["/Width"] = pil_img.size[0]
            obj["/Height"] = pil_img.size[1]
            obj["/BitsPerComponent"] = 8
            obj["/ColorSpace"] = (
                pikepdf.Name.DeviceGray if pil_img.mode == "L" else pikepdf.Name.DeviceRGB
            )
            if "/DecodeParms" in obj:
                del obj["/DecodeParms"]
            recompressed += 1

    return recompressed


class PDFOptimizeService:
    """Stateless compression and structural PDF repair services."""

    @staticmethod
    def compress_pdf(
        data: bytes,
        *,
        level: CompressionPreset = "balanced",
        output_filename: str = "compressed.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        if level not in _PRESET_SETTINGS:
            raise BadRequestError(
                f"Unsupported compression level '{level}'. Expected low, balanced, or extreme.",
                code="INVALID_COMPRESSION_LEVEL",
            )
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        jpeg_quality, max_dim = _PRESET_SETTINGS[level]
        orig_len = len(data)

        recompressed_count = 0
        with pikepdf.open(io.BytesIO(data)) as pdf:
            recompressed_count = _recompress_embedded_images(
                pdf,
                jpeg_quality=jpeg_quality,
                max_dim=max_dim,
            )
            pdf.remove_unreferenced_resources()
            out_buf = io.BytesIO()
            pdf.save(
                out_buf,
                compress_streams=True,
                object_stream_mode=pikepdf.ObjectStreamMode.generate,
                recompress_flate=True,
            )
            candidate_bytes = out_buf.getvalue()

        if len(candidate_bytes) >= orig_len:
            writer = pypdf.PdfWriter()
            for page in reader.pages:
                copied = writer.add_page(page)
                copied.compress_content_streams()
            alt_buf = io.BytesIO()
            writer.write(alt_buf)
            alt_bytes = alt_buf.getvalue()
            if len(alt_bytes) < len(candidate_bytes):
                candidate_bytes = alt_bytes

        final_bytes = candidate_bytes if len(candidate_bytes) < orig_len else data
        final_len = len(final_bytes)
        saved_bytes = max(0, orig_len - final_len)
        saved_pct = round((saved_bytes / orig_len) * 100.0, 2) if orig_len > 0 else 0.0

        stem = Path(output_filename).stem or "compressed"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=final_bytes,
                page_count=page_count,
            ),
            {
                "level": level,
                "page_count": page_count,
                "original_bytes": orig_len,
                "compressed_bytes": final_len,
                "saved_bytes": saved_bytes,
                "saved_percent": saved_pct,
                "images_recompressed": recompressed_count,
            },
        )

    @staticmethod
    def repair_pdf(
        data: bytes,
        *,
        output_filename: str = "repaired.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        if not data or len(data) < 32:
            raise UnprocessableDocumentError(
                "Input data is too small to recover a valid PDF.",
                code="PDF_UNRECOVERABLE",
            )

        pdf_offset = data[:4096].find(b"%PDF-")
        normalized_bytes = data[pdf_offset:] if pdf_offset > 0 else data
        warnings: list[str] = []
        if pdf_offset > 0:
            warnings.append(f"Trimmed {pdf_offset} leading non-PDF bytes.")

        repaired_bytes: bytes | None = None
        recovery_method = "pikepdf-qpdf-rebuild"
        recovered_pages = 0

        try:
            with pikepdf.open(io.BytesIO(normalized_bytes), suppress_warnings=True) as pdf:
                qpdf_warnings = pdf.get_warnings()
                warnings.extend(str(w) for w in qpdf_warnings[:12])
                recovered_pages = len(pdf.pages)
                if 0 < recovered_pages <= max_pages:
                    pdf.remove_unreferenced_resources()
                    out_buf = io.BytesIO()
                    pdf.save(out_buf, fix_metadata_version=True, compress_streams=True)
                    repaired_bytes = out_buf.getvalue()
        except Exception as exc:
            warnings.append(f"Primary qpdf recovery fell back ({type(exc).__name__}).")

        if repaired_bytes is None:
            recovery_method = "pypdf-tolerant-page-salvage"
            try:
                reader = pypdf.PdfReader(io.BytesIO(normalized_bytes), strict=False)
                if reader.is_encrypted:
                    raise UnprocessableDocumentError(
                        "Encrypted PDF cannot be structurally repaired before unlocking.",
                        code="PDF_ENCRYPTED_UNSUPPORTED",
                    )
                writer = pypdf.PdfWriter()
                for page in reader.pages[:max_pages]:
                    writer.add_page(page)
                recovered_pages = len(writer.pages)
                if recovered_pages <= 0:
                    raise UnprocessableDocumentError(
                        "Corrupted PDF contains zero recoverable pages.",
                        code="PDF_UNRECOVERABLE",
                    )
                salvage_buf = io.BytesIO()
                writer.write(salvage_buf)
                repaired_bytes = salvage_buf.getvalue()
            except UnprocessableDocumentError:
                raise
            except Exception as exc:
                raise UnprocessableDocumentError(
                    "Unable to salvage valid pages from damaged PDF bytes.",
                    code="PDF_UNRECOVERABLE",
                ) from exc

        if recovered_pages > max_pages:
            raise BadRequestError(
                f"Recovered PDF has {recovered_pages} pages, exceeding limit ({max_pages}).",
                code="PDF_PAGE_LIMIT_EXCEEDED",
            )

        stem = Path(output_filename).stem or "repaired"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=repaired_bytes,
                page_count=recovered_pages,
            ),
            {
                "recovery_method": recovery_method,
                "recovered_pages": recovered_pages,
                "warnings_detected": len(warnings),
                "warnings": warnings[:10],
            },
        )

    @staticmethod
    def _rasterize_immutable_pdf(
        data: bytes,
        *,
        scale: float,
        jpeg_quality: int,
        max_pages: int,
    ) -> tuple[bytes, int]:
        """Render pages cleanly at bounded scale/JPEG quality into flat image-backed PDF."""
        pdf_doc = pdfium.PdfDocument(data)
        out_buf = io.BytesIO()
        c = reportlab_canvas.Canvas(out_buf)
        page_count = min(len(pdf_doc), max_pages)
        try:
            for p_idx in range(page_count):
                p_obj = pdf_doc[p_idx]
                w_pt, h_pt = p_obj.get_size()
                page_w = max(72.0, float(w_pt))
                page_h = max(72.0, float(h_pt))
                pil_img = p_obj.render(scale=scale).to_pil().convert("RGB")
                p_obj.close()

                img_buf = io.BytesIO()
                pil_img.save(img_buf, format="JPEG", quality=jpeg_quality, optimize=True)
                img_buf.seek(0)
                c.setPageSize((page_w, page_h))
                c.drawImage(ImageReader(img_buf), 0, 0, width=page_w, height=page_h)
                c.showPage()
        finally:
            pdf_doc.close()
        c.save()
        return out_buf.getvalue(), page_count

    @staticmethod
    def flatten_pdf(
        data: bytes,
        *,
        mode: Literal["visual", "forms"] = "visual",
        dpi: int = 150,
        output_filename: str = "flattened.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Flatten interactive forms, annotations, and overlays into immutable static pages."""
        if mode not in {"visual", "forms"}:
            raise BadRequestError(
                "Unsupported flatten mode. Expected 'visual' or 'forms'.",
                code="INVALID_FLATTEN_MODE",
            )
        clamped_dpi = max(72, min(240, int(dpi)))
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)

        if mode == "visual":
            out_bytes, _pc = PDFOptimizeService._rasterize_immutable_pdf(
                data,
                scale=clamped_dpi / 72.0,
                jpeg_quality=88,
                max_pages=max_pages,
            )
            with pikepdf.open(io.BytesIO(out_bytes)) as clean_pdf:
                if "/Metadata" in clean_pdf.Root:
                    del clean_pdf.Root["/Metadata"]
                clean_buf = io.BytesIO()
                clean_pdf.save(clean_buf, compress_streams=True)
                final_bytes = clean_buf.getvalue()
        else:
            stripped_items = 0
            with pikepdf.open(io.BytesIO(data), suppress_warnings=True) as pdf:
                for root_key in ("/AcroForm", "/OpenAction", "/AA", "/JavaScript"):
                    if root_key in pdf.Root:
                        del pdf.Root[root_key]
                        stripped_items += 1
                for page in pdf.pages:
                    if "/Annots" in page.obj:
                        del page.obj["/Annots"]
                        stripped_items += 1
                    if "/AA" in page.obj:
                        del page.obj["/AA"]
                        stripped_items += 1
                pdf.remove_unreferenced_resources()
                out_buf = io.BytesIO()
                pdf.save(out_buf, compress_streams=True, recompress_flate=True)
                final_bytes = out_buf.getvalue()

        stem = Path(output_filename).stem or "flattened"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=final_bytes,
                page_count=page_count,
            ),
            {
                "mode": mode,
                "dpi": clamped_dpi if mode == "visual" else None,
                "page_count": page_count,
                "original_bytes": len(data),
                "output_bytes": len(final_bytes),
                "immutable_visual": mode == "visual",
            },
        )

    @staticmethod
    def fit_target_size_pdf(
        data: bytes,
        *,
        target_kb: int,
        normalize_a4_portrait: bool = False,
        auto_rotate_landscape: bool = False,
        flatten_layers: bool = False,
        output_filename: str = "portal_fitted.pdf",
        max_pages: int = 200,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Fit a PDF strictly under a target KB cap with optional A4 portrait & flatten."""
        if target_kb < 20 or target_kb > 50_000:
            raise BadRequestError(
                "Target size must be between 20 KB and 50,000 KB.",
                code="INVALID_TARGET_SIZE_KB",
            )
        target_bytes = int(target_kb) * 1024
        orig_len = len(data)
        working = data
        reader = _open_unencrypted_reader(working, max_pages=max_pages)
        page_count = len(reader.pages)
        actions: list[str] = []

        if normalize_a4_portrait or auto_rotate_landscape:
            target_w, target_h = 595.28, 841.89
            norm_writer = pypdf.PdfWriter()
            for page in reader.pages:
                src_w = max(1.0, float(page.mediabox.width))
                src_h = max(1.0, float(page.mediabox.height))
                should_rotate = auto_rotate_landscape and src_w > src_h * 1.05
                if normalize_a4_portrait:
                    eff_w, eff_h = (src_h, src_w) if should_rotate else (src_w, src_h)
                    scale = min(target_w / eff_w, target_h / eff_h)
                    tx = (target_w - eff_w * scale) / 2.0
                    ty = (target_h - eff_h * scale) / 2.0
                    transform = pypdf.Transformation()
                    if should_rotate:
                        transform = transform.rotate(90).translate(src_h, 0)
                    transform = transform.scale(scale, scale).translate(tx, ty)
                    blank = norm_writer.add_blank_page(width=target_w, height=target_h)
                    blank.merge_transformed_page(page, transform)
                else:
                    attached = norm_writer.add_page(page)
                    if should_rotate:
                        attached.rotate(90)
            nbuf = io.BytesIO()
            norm_writer.write(nbuf)
            working = nbuf.getvalue()
            if auto_rotate_landscape:
                actions.append("auto_rotated_landscape_scans")
            if normalize_a4_portrait:
                actions.append("normalized_a4_portrait")

        if flatten_layers:
            flat_art, _m = PDFOptimizeService.flatten_pdf(
                working, mode="forms", output_filename=output_filename, max_pages=max_pages
            )
            working = flat_art.data
            actions.append("flattened_forms_and_scripts")

        best_bytes = working
        strategy_used = "vector-lossless"

        # Step 1: Try clean lossless/balanced compression first to keep vector text sharp
        comp_art, _m = PDFOptimizeService.compress_pdf(
            working, level="balanced", output_filename=output_filename, max_pages=max_pages
        )
        if len(comp_art.data) < len(best_bytes):
            best_bytes = comp_art.data

        # Step 2: Progressive embedded image JPEG optimization
        if len(best_bytes) > target_bytes:
            for q_step, dim_step in ((62, 1150), (44, 900), (30, 720)):
                with pikepdf.open(io.BytesIO(working)) as pdf:
                    _recompress_embedded_images(pdf, jpeg_quality=q_step, max_dim=dim_step)
                    pdf.remove_unreferenced_resources()
                    pbuf = io.BytesIO()
                    pdf.save(
                        pbuf,
                        compress_streams=True,
                        object_stream_mode=pikepdf.ObjectStreamMode.generate,
                        recompress_flate=True,
                    )
                    cand = pbuf.getvalue()
                if len(cand) < len(best_bytes):
                    best_bytes = cand
                    strategy_used = f"vector-image-recompress-q{q_step}"
                if len(best_bytes) <= target_bytes:
                    break

        # Step 3: Progressive rasterized scale/JPEG search if still over target KB
        if len(best_bytes) > target_bytes:
            for scale_step, q_step in (
                (1.35, 72),
                (1.1, 60),
                (0.95, 48),
                (0.8, 38),
                (0.68, 30),
                (0.56, 24),
                (0.45, 18),
            ):
                cand, _pc = PDFOptimizeService._rasterize_immutable_pdf(
                    working, scale=scale_step, jpeg_quality=q_step, max_pages=max_pages
                )
                if len(cand) < len(best_bytes):
                    best_bytes = cand
                    strategy_used = f"adaptive-raster-s{scale_step}-q{q_step}"
                if len(best_bytes) <= target_bytes:
                    break

        target_met = len(best_bytes) <= target_bytes
        stem = Path(output_filename).stem or "portal_fitted"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=best_bytes,
                page_count=page_count,
            ),
            {
                "target_kb": target_kb,
                "target_bytes": target_bytes,
                "original_bytes": orig_len,
                "final_bytes": len(best_bytes),
                "final_kb": round(len(best_bytes) / 1024.0, 1),
                "target_met": target_met,
                "strategy_used": strategy_used,
                "actions_applied": actions,
                "page_count": page_count,
            },
        )

    @staticmethod
    def smart_clean_and_booklet(
        blobs: list[bytes],
        *,
        action: Literal["remove_blanks", "duplex_collate", "two_up_booklet"],
        reverse_backs: bool = True,
        blank_white_ratio: float = 0.994,
        output_filename: str = "smart_cleaned.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Remove blank pages, collate front+back duplex scans, or build 2-up print layout."""
        if not blobs:
            raise BadRequestError("At least one PDF input is required.", code="MISSING_PDF")
        stem = Path(output_filename).stem or "smart_cleaned"

        if action == "remove_blanks":
            reader = _open_unencrypted_reader(blobs[0], max_pages=max_pages)
            total = len(reader.pages)
            pdf_doc = pdfium.PdfDocument(blobs[0])
            kept_indices: list[int] = []
            removed_pages: list[int] = []
            try:
                for p_idx in range(total):
                    txt = (reader.pages[p_idx].extract_text() or "").strip()
                    if len(txt) >= 4:
                        kept_indices.append(p_idx)
                        continue
                    p_obj = pdf_doc[p_idx]
                    gray = p_obj.render(scale=0.32).to_pil().convert("L")
                    p_obj.close()
                    hist = gray.histogram()
                    total_px = max(1, sum(hist))
                    white_px = sum(hist[244:])
                    white_ratio = white_px / float(total_px)
                    if white_ratio >= blank_white_ratio:
                        removed_pages.append(p_idx + 1)
                    else:
                        kept_indices.append(p_idx)
            finally:
                pdf_doc.close()

            if not kept_indices:
                kept_indices = [0]
                removed_pages = [p for p in removed_pages if p != 1]

            writer = pypdf.PdfWriter()
            for idx in kept_indices:
                writer.add_page(reader.pages[idx])
            out_buf = io.BytesIO()
            writer.write(out_buf)
            return (
                make_artifact(
                    filename=f"{stem}.pdf",
                    mime_type="application/pdf",
                    data=out_buf.getvalue(),
                    page_count=len(writer.pages),
                ),
                {
                    "action": "remove_blanks",
                    "original_pages": total,
                    "kept_pages": len(writer.pages),
                    "removed_count": len(removed_pages),
                    "removed_pages": removed_pages[:100],
                },
            )

        if action == "duplex_collate":
            if len(blobs) < 2:
                raise BadRequestError(
                    "Duplex collation requires two PDFs: Front pages PDF and Back pages PDF.",
                    code="DUPLEX_REQUIRES_TWO_PDFS",
                )
            fronts = _open_unencrypted_reader(blobs[0], max_pages=max_pages)
            backs = _open_unencrypted_reader(blobs[1], max_pages=max_pages)
            front_pages = list(fronts.pages)
            back_pages = list(reversed(backs.pages)) if reverse_backs else list(backs.pages)
            if len(front_pages) + len(back_pages) > max_pages:
                raise BadRequestError(
                    f"Combined page count exceeds limit ({max_pages}).",
                    code="PDF_PAGE_LIMIT_EXCEEDED",
                )
            writer = pypdf.PdfWriter()
            for idx in range(max(len(front_pages), len(back_pages))):
                if idx < len(front_pages):
                    writer.add_page(front_pages[idx])
                if idx < len(back_pages):
                    writer.add_page(back_pages[idx])
            out_buf = io.BytesIO()
            writer.write(out_buf)
            return (
                make_artifact(
                    filename=f"{stem}.pdf",
                    mime_type="application/pdf",
                    data=out_buf.getvalue(),
                    page_count=len(writer.pages),
                ),
                {
                    "action": "duplex_collate",
                    "front_pages": len(front_pages),
                    "back_pages": len(back_pages),
                    "reverse_backs": reverse_backs,
                    "total_pages": len(writer.pages),
                },
            )

        if action == "two_up_booklet":
            reader = _open_unencrypted_reader(blobs[0], max_pages=max_pages)
            sheet_w, sheet_h = 841.89, 595.28  # Landscape A4
            half_w = sheet_w / 2.0
            margin = 16.0
            slot_w = half_w - margin * 1.5
            slot_h = sheet_h - margin * 2.0
            writer = pypdf.PdfWriter()
            pages_list = list(reader.pages)
            for idx in range(0, len(pages_list), 2):
                blank = writer.add_blank_page(width=sheet_w, height=sheet_h)
                for col_idx, p_idx in enumerate((idx, idx + 1)):
                    if p_idx >= len(pages_list):
                        break
                    src_page = pages_list[p_idx]
                    src_w = max(1.0, float(src_page.mediabox.width))
                    src_h = max(1.0, float(src_page.mediabox.height))
                    scale = min(slot_w / src_w, slot_h / src_h)
                    x_origin = margin + col_idx * (half_w - margin * 0.25)
                    tx = x_origin + (slot_w - src_w * scale) / 2.0
                    ty = margin + (slot_h - src_h * scale) / 2.0
                    blank.merge_transformed_page(
                        src_page,
                        pypdf.Transformation().scale(scale, scale).translate(tx, ty),
                    )
            out_buf = io.BytesIO()
            writer.write(out_buf)
            return (
                make_artifact(
                    filename=f"{stem}.pdf",
                    mime_type="application/pdf",
                    data=out_buf.getvalue(),
                    page_count=len(writer.pages),
                ),
                {
                    "action": "two_up_booklet",
                    "source_pages": len(pages_list),
                    "sheet_pages": len(writer.pages),
                    "paper_saved_percent": round(
                        (1.0 - len(writer.pages) / max(1, len(pages_list))) * 100.0, 1
                    ),
                },
            )

        raise BadRequestError(
            f"Unsupported smart clean action '{action}'.",
            code="INVALID_SMART_CLEAN_ACTION",
        )
