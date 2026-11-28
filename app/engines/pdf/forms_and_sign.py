"""Pure PDF interactive AcroForm inspection/filling, simple e-signing, watermarks & numbering."""

import hashlib
import html
import io
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pypdf
import qrcode
from pypdf.generic import BooleanObject, NameObject
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from app.core.exceptions import BadRequestError
from app.engines.pdf.operations import GeneratedArtifact, _open_unencrypted_reader, make_artifact

logger = logging.getLogger(__name__)


def _pdf_stamp_overlay(
    width_pt: float,
    height_pt: float,
    draw_fn: Callable[[canvas.Canvas, float, float], None],
) -> pypdf.PageObject:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(width_pt, height_pt))
    draw_fn(c, width_pt, height_pt)
    c.save()
    overlay_reader = pypdf.PdfReader(io.BytesIO(buf.getvalue()))
    return overlay_reader.pages[0]


def _build_qr_image_reader(payload: str) -> ImageReader:
    """Generate a high-contrast QR integrity stamp PNG wrapped for ReportLab drawing."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=4,
        border=1,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#111827", back_color="#FFFFFF")
    png_buf = io.BytesIO()
    img.save(png_buf, format="PNG")
    png_buf.seek(0)
    return ImageReader(png_buf)


class PDFFormsAndSignService:
    """Stateless AcroForm, stamping, page numbering, and simple e-sign certificate engine."""

    @staticmethod
    def inspect_form_fields(
        data: bytes,
        *,
        max_pages: int = 500,
    ) -> dict[str, Any]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        raw_fields = reader.get_fields() or {}
        fields: list[dict[str, Any]] = []
        for name, meta in raw_fields.items():
            f_type = str(meta.get("/FT", "/Tx"))
            val = meta.get("/V")
            fields.append(
                {
                    "name": str(name),
                    "field_type": f_type.lstrip("/"),
                    "current_value": None if val is None else str(val),
                    "alternate_name": (
                        str(meta.get("/TU")) if meta.get("/TU") is not None else None
                    ),
                }
            )
        return {
            "page_count": len(reader.pages),
            "field_count": len(fields),
            "fields": fields,
        }

    @staticmethod
    def fill_form_fields(
        data: bytes,
        *,
        field_values: dict[str, str | bool],
        output_filename: str = "filled_form.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        if not field_values:
            raise BadRequestError(
                "At least one form field value must be supplied.",
                code="EMPTY_FORM_VALUES",
            )
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        writer = pypdf.PdfWriter()
        writer.append(reader)

        existing_fields = reader.get_fields() or {}
        formatted_values: dict[str, str | list[str]] = {}
        for key, raw_val in field_values.items():
            if key not in existing_fields:
                continue
            if isinstance(raw_val, bool):
                formatted_values[key] = "/Yes" if raw_val else "/Off"
            else:
                formatted_values[key] = str(raw_val)

        if "/AcroForm" in writer._root_object:
            acro = writer._root_object["/AcroForm"]
            if isinstance(acro, pypdf.generic.DictionaryObject):
                acro[NameObject("/NeedAppearances")] = BooleanObject(True)

        for page in writer.pages:
            writer.update_page_form_field_values(page, formatted_values, auto_regenerate=False)

        out_buf = io.BytesIO()
        writer.write(out_buf)
        stem = Path(output_filename).stem or "filled_form"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_buf.getvalue(),
                page_count=len(writer.pages),
            ),
            {
                "page_count": len(writer.pages),
                "updated_fields_count": len(formatted_values),
                "available_fields_count": len(existing_fields),
            },
        )

    @staticmethod
    def sign_pdf_simple(
        data: bytes,
        *,
        signer_name: str,
        signer_email: str | None = None,
        reason: str = "Document approval",
        page_number: int | None = None,
        add_audit_page: bool = True,
        output_filename: str = "signed.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Apply visual e-signature stamp + tamper-evident SHA-256 completion certificate page."""
        clean_name = signer_name.strip()
        if len(clean_name) < 2:
            raise BadRequestError(
                "Signer name must be at least 2 characters.",
                code="INVALID_SIGNER_NAME",
            )

        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        orig_count = len(reader.pages)
        target_page_idx = (
            (page_number - 1)
            if page_number and 1 <= page_number <= orig_count
            else (orig_count - 1)
        )
        doc_sha256 = hashlib.sha256(data).hexdigest()
        signed_at_iso = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        qr_payload = (
            f"PDFOLIR-ESIGN|SHA256:{doc_sha256[:32]}|SIGNER:{clean_name[:28]}|UTC:{signed_at_iso}"
        )
        qr_reader = _build_qr_image_reader(qr_payload)

        existing_crypto_sigs = 0
        try:
            from pyhanko.pdf_utils.reader import PdfFileReader

            hanko_reader = PdfFileReader(io.BytesIO(data), strict=False)
            existing_crypto_sigs = len(hanko_reader.embedded_signatures)
        except Exception as exc:
            logger.debug("Signature inspection skipped: %s", type(exc).__name__)
            existing_crypto_sigs = 0

        writer = pypdf.PdfWriter()
        for idx, page in enumerate(reader.pages):
            copied = writer.add_page(page)
            if idx == target_page_idx:
                w = float(copied.mediabox.width)
                h = float(copied.mediabox.height)

                def _draw_sig_box(c: canvas.Canvas, pw: float, _ph: float) -> None:
                    box_w = min(286.0, pw - 40.0)
                    box_h = 70.0
                    x = max(20.0, pw - box_w - 24.0)
                    y = 24.0
                    c.saveState()
                    c.setFillColor(colors.HexColor("#F5F3FF"))
                    c.setStrokeColor(colors.HexColor("#7C3AED"))
                    c.setLineWidth(1.2)
                    c.roundRect(x, y, box_w, box_h, 6, fill=1, stroke=1)
                    c.setFillColor(colors.HexColor("#4C1D95"))
                    c.setFont("Helvetica-Bold", 8.2)
                    c.drawString(x + 10, y + box_h - 15, f"E-SIGNED: {clean_name[:24]}")
                    c.setFillColor(colors.HexColor("#1F2937"))
                    c.setFont("Helvetica", 7.0)
                    c.drawString(x + 10, y + box_h - 28, f"Reason: {reason[:30]}")
                    c.drawString(x + 10, y + box_h - 40, f"UTC: {signed_at_iso}")
                    c.drawString(x + 10, y + box_h - 52, f"SHA-256: {doc_sha256[:18]}...")
                    qr_size = 50.0
                    qr_x = x + box_w - qr_size - 9.0
                    qr_y = y + (box_h - qr_size) / 2.0
                    c.drawImage(qr_reader, qr_x, qr_y, width=qr_size, height=qr_size)
                    c.restoreState()

                copied.merge_page(_pdf_stamp_overlay(w, h, _draw_sig_box))

        if add_audit_page:
            cert_buf = io.BytesIO()
            c = canvas.Canvas(cert_buf, pagesize=A4)
            cw, ch = A4
            c.setFillColor(colors.HexColor("#111827"))
            c.rect(0, ch - 82, cw, 82, fill=1, stroke=0)
            c.setFillColor(colors.white)
            c.setFont("Helvetica-Bold", 16)
            c.drawString(42, ch - 45, "PDFOLIR Electronic Signature Certificate")
            c.setFont("Helvetica", 9.5)
            c.setFillColor(colors.HexColor("#C4B5FD"))
            c.drawString(
                42, ch - 65, "Simple Electronic Signature Stamp & SHA-256 Integrity Record"
            )

            c.setFillColor(colors.HexColor("#111827"))
            rows = [
                ("Signer Name", clean_name),
                ("Signer Email", signer_email.strip() if signer_email else "Not provided"),
                ("Approval Reason", reason.strip()[:120]),
                ("Signed Timestamp", signed_at_iso),
                ("Target Stamp Page", str(target_page_idx + 1)),
                ("Pre-existing PAdES Signatures", str(existing_crypto_sigs)),
                ("Source Document SHA-256", doc_sha256),
            ]
            y_pos = ch - 130
            for label, val in rows:
                c.setFont("Helvetica-Bold", 10)
                c.drawString(42, y_pos, f"{html.unescape(label)}:")
                c.setFont("Helvetica", 10)
                c.drawString(215, y_pos, val[:58])
                y_pos -= 24

            cert_qr_size = 110.0
            c.drawImage(
                qr_reader,
                cw - cert_qr_size - 42,
                ch - 208,
                width=cert_qr_size,
                height=cert_qr_size,
            )
            c.setFont("Helvetica", 7.5)
            c.setFillColor(colors.HexColor("#4B5563"))
            c.drawCentredString(
                cw - cert_qr_size / 2 - 42,
                ch - 220,
                "Scan QR · Integrity Seal",
            )
            c.save()
            cert_reader = pypdf.PdfReader(io.BytesIO(cert_buf.getvalue()))
            writer.add_page(cert_reader.pages[0])

        out_buf = io.BytesIO()
        writer.write(out_buf)
        stem = Path(output_filename).stem or "signed"
        final_count = len(writer.pages)
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_buf.getvalue(),
                page_count=final_count,
            ),
            {
                "signature_mode": "visual_simple_esign_with_sha256_certificate",
                "signer_name": clean_name,
                "signed_at_utc": signed_at_iso,
                "source_sha256": doc_sha256,
                "existing_pades_signatures": existing_crypto_sigs,
                "page_count": final_count,
            },
        )

    @staticmethod
    def watermark_or_number_pdf(
        data: bytes,
        *,
        mode: str,
        text_value: str = "CONFIDENTIAL",
        position: str = "bottom-center",
        output_filename: str | None = None,
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        writer = pypdf.PdfWriter()

        for idx, page in enumerate(reader.pages, start=1):
            copied = writer.add_page(page)
            w = float(copied.mediabox.width)
            h = float(copied.mediabox.height)

            if mode == "watermark":
                label = (text_value or "CONFIDENTIAL").strip()[:60]

                def _draw_wm(c: canvas.Canvas, pw: float, ph: float, lbl: str = label) -> None:
                    c.saveState()
                    c.translate(pw / 2.0, ph / 2.0)
                    c.rotate(38)
                    c.setFillColorRGB(0.55, 0.36, 0.96, alpha=0.28)
                    c.setFont("Helvetica-Bold", 36)
                    c.drawCentredString(0, 0, lbl)
                    c.restoreState()

                copied.merge_page(_pdf_stamp_overlay(w, h, _draw_wm))
            else:
                lbl = f"Page {idx} of {page_count}"

                def _draw_pn(c: canvas.Canvas, pw: float, _ph: float, txt: str = lbl) -> None:
                    c.saveState()
                    c.setFillColor(colors.HexColor("#374151"))
                    c.setFont("Helvetica", 9.5)
                    if position == "bottom-right":
                        c.drawRightString(pw - 28, 20, txt)
                    elif position == "bottom-left":
                        c.drawString(28, 20, txt)
                    else:
                        c.drawCentredString(pw / 2.0, 20, txt)
                    c.restoreState()

                copied.merge_page(_pdf_stamp_overlay(w, h, _draw_pn))

        out_buf = io.BytesIO()
        writer.write(out_buf)
        default_stem = "watermarked" if mode == "watermark" else "numbered"
        stem = Path(output_filename or default_stem).stem or default_stem
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_buf.getvalue(),
                page_count=page_count,
            ),
            {"mode": mode, "page_count": page_count},
        )
