"""Bounded PDF page rasterization for thumbnail PNG rendering via PDFium & Pillow."""

import io

import pypdfium2
from PIL import Image

from app.core.constants import DEFAULT_THUMBNAIL_WIDTH, MAX_THUMBNAIL_WIDTH, MIN_THUMBNAIL_WIDTH
from app.core.exceptions import BadRequestError, UnprocessableDocumentError


class PDFRenderingService:
    """Renders individual PDF pages into size-bounded PNG thumbnails cleanly."""

    @staticmethod
    def render_page_png(
        data: bytes,
        *,
        page_number: int,
        target_width: int = DEFAULT_THUMBNAIL_WIDTH,
    ) -> bytes:
        """Render 1-based PDF page as PNG with bounded pixel dimensions."""
        clamped_width = max(MIN_THUMBNAIL_WIDTH, min(MAX_THUMBNAIL_WIDTH, target_width))
        if page_number < 1:
            raise BadRequestError("Page number must be >= 1.", code="INVALID_PAGE_NUMBER")

        try:
            pdf_doc = pypdfium2.PdfDocument(data)
        except Exception as exc:
            raise UnprocessableDocumentError(
                "Unable to open PDF for thumbnail rendering.",
                code="PDF_RENDER_OPEN_FAILED",
            ) from exc

        try:
            total_pages = len(pdf_doc)
            if page_number > total_pages:
                raise BadRequestError(
                    f"Requested page {page_number} exceeds document page count ({total_pages}).",
                    code="PAGE_OUT_OF_RANGE",
                )

            page = pdf_doc[page_number - 1]
            try:
                raw_width, _raw_height = page.get_size()
                scale = clamped_width / max(float(raw_width), 1.0)
                scale = max(0.1, min(3.0, scale))
                bitmap = page.render(scale=scale)
                pil_image = bitmap.to_pil()
                if pil_image.mode not in ("RGB", "RGBA"):
                    pil_image = pil_image.convert("RGB")
                if pil_image.width > clamped_width:
                    ratio = clamped_width / float(pil_image.width)
                    new_height = max(1, int(pil_image.height * ratio))
                    pil_image = pil_image.resize(
                        (clamped_width, new_height),
                        Image.Resampling.LANCZOS,
                    )
                output = io.BytesIO()
                pil_image.save(output, format="PNG", optimize=True)
                return output.getvalue()
            finally:
                page.close()
        except BadRequestError:
            raise
        except Exception as exc:
            raise UnprocessableDocumentError(
                f"Failed to render page {page_number} thumbnail.",
                code="PDF_THUMBNAIL_FAILED",
            ) from exc
        finally:
            pdf_doc.close()
