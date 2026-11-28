"""Pure PDF optimization, compression, and structural repair engines."""

import io
import logging
from pathlib import Path
from typing import Any, Literal

import pikepdf
import pypdf
from PIL import Image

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
