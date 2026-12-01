"""Pure PDF security engines: AES-256 protect, unlock, sanitize, and true redaction."""

import io
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pdfplumber
import pikepdf
import pypdf
import pypdfium2 as pdfium
from PIL import Image, ImageDraw
from pypdf.constants import UserAccessPermissions

from app.core.exceptions import BadRequestError, UnprocessableDocumentError
from app.engines.pdf.operations import GeneratedArtifact, _open_unencrypted_reader, make_artifact

logger = logging.getLogger(__name__)

_PII_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PII_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]?\d{3,4}[\s.-]?\d{4}(?!\w)"
)
_PII_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_PII_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PII_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_PII_AADHAAR_RE = re.compile(r"\b\d{4}[\s-]\d{4}[\s-]\d{4}\b")
_PII_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def _is_valid_luhn(raw_digits: str) -> bool:
    """Validate 13..19 digit card numbers with standard Luhn checksum."""
    digits = re.sub(r"\D", "", raw_digits)
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _count_pdf_pages_or_raise(data: bytes, *, max_pages: int, password: str | None = None) -> int:
    reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted:
        if not password:
            raise UnprocessableDocumentError(
                "Encrypted PDF requires a password.",
                code="PDF_ENCRYPTED_UNSUPPORTED",
            )
        status = reader.decrypt(password)
        if status == pypdf.PasswordType.NOT_DECRYPTED:
            raise BadRequestError(
                "Supplied password did not unlock the PDF.",
                code="PDF_INVALID_PASSWORD",
            )
    page_count = len(reader.pages)
    if page_count <= 0:
        raise UnprocessableDocumentError("PDF contains zero pages.", code="PDF_EMPTY")
    if page_count > max_pages:
        raise BadRequestError(
            f"PDF has {page_count} pages, exceeding the workspace safety limit ({max_pages}).",
            code="PDF_PAGE_LIMIT_EXCEEDED",
        )
    return page_count


class PDFSecurityService:
    """Stateless pure-PDF security operations executed inside isolated worker subprocesses."""

    @staticmethod
    def protect_pdf(
        data: bytes,
        *,
        user_password: str,
        owner_password: str | None = None,
        allow_printing: bool = True,
        allow_copying: bool = False,
        output_filename: str = "protected.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        cleaned_user_pw = user_password.strip()
        if len(cleaned_user_pw) < 4 or len(cleaned_user_pw) > 128:
            raise BadRequestError(
                "User password must be 4..128 characters long.",
                code="INVALID_PDF_PASSWORD",
            )
        cleaned_owner_pw = (owner_password or "").strip() or None
        reader = _open_unencrypted_reader(data, max_pages=max_pages)

        perm_bits = UserAccessPermissions.EXTRACT_TEXT_AND_GRAPHICS
        if allow_printing:
            perm_bits |= UserAccessPermissions.PRINT | UserAccessPermissions.PRINT_TO_REPRESENTATION
        if allow_copying:
            perm_bits |= UserAccessPermissions.EXTRACT
        permissions = UserAccessPermissions(perm_bits)

        writer = pypdf.PdfWriter()
        writer.append(reader)
        writer.encrypt(
            user_password=cleaned_user_pw,
            owner_password=cleaned_owner_pw,
            algorithm="AES-256",
            permissions_flag=permissions,
        )
        out_buf = io.BytesIO()
        writer.write(out_buf)
        out_bytes = out_buf.getvalue()

        verify_reader = pypdf.PdfReader(io.BytesIO(out_bytes), strict=False)
        if not verify_reader.is_encrypted:
            raise UnprocessableDocumentError(
                "Encrypted PDF failed encryption flag verification.",
                code="PDF_ENCRYPTION_VERIFICATION_FAILED",
            )
        if verify_reader.decrypt(cleaned_user_pw) == pypdf.PasswordType.NOT_DECRYPTED:
            raise UnprocessableDocumentError(
                "Encrypted PDF failed password unlock verification.",
                code="PDF_ENCRYPTION_VERIFICATION_FAILED",
            )
        page_count = len(verify_reader.pages)

        return (
            make_artifact(
                filename=output_filename if output_filename.endswith(".pdf") else "protected.pdf",
                mime_type="application/pdf",
                data=out_bytes,
                page_count=page_count,
            ),
            {
                "algorithm": "AES-256",
                "page_count": page_count,
                "allow_printing": allow_printing,
                "allow_copying": allow_copying,
            },
        )

    @staticmethod
    def unlock_pdf(
        data: bytes,
        *,
        password: str,
        output_filename: str = "unlocked.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        if not password:
            raise BadRequestError(
                "A password is required to unlock an encrypted PDF.",
                code="MISSING_PDF_PASSWORD",
            )
        try:
            reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        except Exception as exc:
            raise UnprocessableDocumentError(
                "Uploaded PDF could not be parsed for unlocking.",
                code="PDF_UNPARSEABLE",
            ) from exc

        was_encrypted = bool(reader.is_encrypted)
        if was_encrypted:
            result = reader.decrypt(password)
            if result == pypdf.PasswordType.NOT_DECRYPTED:
                raise BadRequestError(
                    "Incorrect PDF password. Supply the valid user or owner password.",
                    code="PDF_INVALID_PASSWORD",
                )

        page_count = len(reader.pages)
        if page_count <= 0:
            raise UnprocessableDocumentError("PDF contains zero pages.", code="PDF_EMPTY")
        if page_count > max_pages:
            raise BadRequestError(
                f"PDF exceeds workspace limit ({page_count} > {max_pages}).",
                code="PDF_PAGE_LIMIT_EXCEEDED",
            )

        writer = pypdf.PdfWriter()
        writer.append(reader)
        out_buf = io.BytesIO()
        writer.write(out_buf)
        out_bytes = out_buf.getvalue()

        verify = pypdf.PdfReader(io.BytesIO(out_bytes), strict=False)
        if verify.is_encrypted:
            raise UnprocessableDocumentError(
                "Output PDF remains encrypted after unlock.",
                code="PDF_UNLOCK_FAILED",
            )

        return (
            make_artifact(
                filename=output_filename if output_filename.endswith(".pdf") else "unlocked.pdf",
                mime_type="application/pdf",
                data=out_bytes,
                page_count=len(verify.pages),
            ),
            {
                "was_encrypted": was_encrypted,
                "page_count": len(verify.pages),
            },
        )

    @staticmethod
    def sanitize_pdf(
        data: bytes,
        *,
        strip_javascript: bool = True,
        strip_embedded_files: bool = True,
        strip_metadata: bool = True,
        output_filename: str = "sanitized.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        page_count = _count_pdf_pages_or_raise(data, max_pages=max_pages)
        removed_items: list[str] = []

        with pikepdf.open(io.BytesIO(data)) as pdf:
            root = pdf.Root

            if strip_javascript:
                if "/OpenAction" in root:
                    del root["/OpenAction"]
                    removed_items.append("root_open_action")
                if "/AA" in root:
                    del root["/AA"]
                    removed_items.append("root_additional_actions")
                if "/Names" in root and isinstance(root.Names, pikepdf.Dictionary):
                    for key_name in ("/JavaScript", "/JS"):
                        if key_name in root.Names:
                            del root.Names[key_name]
                            removed_items.append(f"names_{key_name.strip('/').lower()}")
                for page in pdf.pages:
                    obj = page.obj
                    if "/AA" in obj:
                        del obj["/AA"]
                        removed_items.append("page_aa")
                    if "/Annots" in obj and isinstance(obj["/Annots"], pikepdf.Array):
                        kept_annots: list[pikepdf.Object] = []
                        for annot in obj["/Annots"]:
                            action = annot.get("/A")
                            if isinstance(action, pikepdf.Dictionary):
                                s_val = str(action.get("/S", ""))
                                if s_val in {"/JavaScript", "/Launch", "/SubmitForm"}:
                                    removed_items.append(f"annot_{s_val.strip('/').lower()}")
                                    continue
                            kept_annots.append(annot)
                        obj["/Annots"] = pikepdf.Array(kept_annots)

            if (
                strip_embedded_files
                and "/Names" in root
                and isinstance(root.Names, pikepdf.Dictionary)
                and "/EmbeddedFiles" in root.Names
            ):
                del root.Names["/EmbeddedFiles"]
                removed_items.append("embedded_files")

            if strip_metadata:
                if "/Metadata" in root:
                    del root["/Metadata"]
                    removed_items.append("xmp_metadata")
                if "/Info" in pdf.trailer:
                    del pdf.trailer["/Info"]
                    removed_items.append("docinfo_metadata")

            out_buf = io.BytesIO()
            pdf.save(out_buf)
            out_bytes = out_buf.getvalue()

        return (
            make_artifact(
                filename=output_filename if output_filename.endswith(".pdf") else "sanitized.pdf",
                mime_type="application/pdf",
                data=out_bytes,
                page_count=page_count,
            ),
            {
                "page_count": page_count,
                "removed_features": sorted(set(removed_items)),
                "removed_count": len(removed_items),
            },
        )

    @staticmethod
    def redact_pdf(
        data: bytes,
        *,
        terms: list[str] | None = None,
        page_boxes: list[dict[str, float]] | None = None,
        wipe_metadata: bool = True,
        output_filename: str = "redacted.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Perform true destructive content-stream, metadata, and raster-mask redaction."""
        cleaned_terms = [t.strip() for t in (terms or []) if t and t.strip()]
        cleaned_boxes = list(page_boxes or [])
        if not cleaned_terms and not cleaned_boxes and not wipe_metadata:
            raise BadRequestError(
                "Provide at least one sensitive term, coordinate region, or metadata option.",
                code="EMPTY_REDACTION_SPEC",
            )

        page_count = _count_pdf_pages_or_raise(data, max_pages=max_pages)
        boxes_by_page: dict[int, list[tuple[float, float, float, float]]] = {}
        for box in cleaned_boxes:
            p_num = int(box.get("page_number", 1))
            if 1 <= p_num <= page_count:
                boxes_by_page.setdefault(p_num, []).append(
                    (
                        float(box.get("x", 0.0)),
                        float(box.get("y", 0.0)),
                        float(box.get("width", 0.0)),
                        float(box.get("height", 0.0)),
                    )
                )

        matched_words_count = 0
        if cleaned_terms:
            lowered_terms = [t.lower() for t in cleaned_terms]
            with pdfplumber.open(io.BytesIO(data)) as plumber_pdf:
                for idx, plum_page in enumerate(plumber_pdf.pages, start=1):
                    pw = float(plum_page.width or 612.0)
                    ph = float(plum_page.height or 792.0)
                    for word in plum_page.extract_words() or []:
                        w_text = str(word.get("text", "")).lower()
                        if any(term in w_text for term in lowered_terms):
                            matched_words_count += 1
                            nx = max(0.0, float(word["x0"]) / pw)
                            ny = max(0.0, float(word["top"]) / ph)
                            nw = max(0.01, (float(word["x1"]) - float(word["x0"])) / pw)
                            nh = max(0.01, (float(word["bottom"]) - float(word["top"])) / ph)
                            boxes_by_page.setdefault(idx, []).append((nx, ny, nw, nh))

        scrubbed_stream_ops = 0
        with pikepdf.open(io.BytesIO(data)) as pdf:
            if cleaned_terms:
                term_patterns = [re.compile(re.escape(t), re.IGNORECASE) for t in cleaned_terms]
                for pk_page in pdf.pages:
                    commands = pikepdf.parse_content_stream(pk_page)
                    new_commands: list[
                        pikepdf.ContentStreamInstruction | pikepdf.ContentStreamInlineImage
                    ] = []
                    for instr in commands:
                        if not isinstance(instr, pikepdf.ContentStreamInstruction):
                            new_commands.append(instr)
                            continue
                        op_name = str(instr.operator)
                        if op_name in {"Tj", "TJ", "'", '"'}:
                            new_operands: list[Any] = []
                            for operand in instr.operands:
                                if isinstance(operand, pikepdf.String):
                                    s_val = str(operand)
                                    replaced = s_val
                                    for pat in term_patterns:
                                        replaced = pat.sub("[REDACTED]", replaced)
                                    if replaced != s_val:
                                        scrubbed_stream_ops += 1
                                    new_operands.append(pikepdf.String(replaced))
                                elif isinstance(operand, pikepdf.Array):
                                    arr_items: list[Any] = []
                                    for elem in operand:
                                        if isinstance(elem, pikepdf.String):
                                            e_val = str(elem)
                                            replaced_e = e_val
                                            for pat in term_patterns:
                                                replaced_e = pat.sub("[REDACTED]", replaced_e)
                                            if replaced_e != e_val:
                                                scrubbed_stream_ops += 1
                                            arr_items.append(pikepdf.String(replaced_e))
                                        else:
                                            arr_items.append(elem)
                                    new_operands.append(pikepdf.Array(arr_items))
                                else:
                                    new_operands.append(operand)
                            new_commands.append(
                                pikepdf.ContentStreamInstruction(new_operands, instr.operator)
                            )
                        else:
                            new_commands.append(instr)
                    new_stream = pikepdf.unparse_content_stream(new_commands)
                    pk_page.obj[pikepdf.Name.Contents] = pdf.make_stream(new_stream)

            pages_to_flatten = sorted(boxes_by_page.keys())
            if pages_to_flatten:
                mid_buf = io.BytesIO()
                pdf.save(mid_buf)
                mid_bytes = mid_buf.getvalue()

                pdf_doc = pdfium.PdfDocument(mid_bytes)
                writer = pypdf.PdfWriter()
                mid_reader = pypdf.PdfReader(io.BytesIO(mid_bytes), strict=False)
                for page_idx in range(len(pdf_doc)):
                    page_num = page_idx + 1
                    if page_num in boxes_by_page:
                        p_obj = pdf_doc[page_idx]
                        bitmap = p_obj.render(scale=2.0)
                        pil_img: Image.Image = bitmap.to_pil().convert("RGB")
                        p_obj.close()
                        draw = ImageDraw.Draw(pil_img)
                        iw, ih = pil_img.size
                        for nx, ny, nw, nh in boxes_by_page[page_num]:
                            x0 = int(max(0, min(iw, nx * iw)))
                            y0 = int(max(0, min(ih, ny * ih)))
                            x1 = int(max(x0 + 2, min(iw, (nx + nw) * iw)))
                            y1 = int(max(y0 + 2, min(ih, (ny + nh) * ih)))
                            draw.rectangle([x0, y0, x1, y1], fill=(0, 0, 0))
                        single_buf = io.BytesIO()
                        pil_img.save(single_buf, format="PDF", resolution=144.0)
                        single_reader = pypdf.PdfReader(io.BytesIO(single_buf.getvalue()))
                        writer.add_page(single_reader.pages[0])
                    else:
                        writer.add_page(mid_reader.pages[page_idx])

                pdf_doc.close()
                out_buf = io.BytesIO()
                writer.write(out_buf)
                out_bytes = out_buf.getvalue()
            else:
                out_buf = io.BytesIO()
                pdf.save(out_buf)
                out_bytes = out_buf.getvalue()

        if wipe_metadata:
            with pikepdf.open(io.BytesIO(out_bytes)) as final_pdf:
                if "/Metadata" in final_pdf.Root:
                    del final_pdf.Root["/Metadata"]
                if "/Info" in final_pdf.trailer:
                    del final_pdf.trailer["/Info"]
                final_buf = io.BytesIO()
                final_pdf.save(final_buf)
                out_bytes = final_buf.getvalue()

        stem = Path(output_filename).stem or "redacted"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_bytes,
                page_count=page_count,
            ),
            {
                "page_count": page_count,
                "terms_supplied": len(cleaned_terms),
                "matched_words_count": matched_words_count,
                "scrubbed_stream_tokens": scrubbed_stream_ops,
                "flattened_redacted_pages": len(boxes_by_page),
                "metadata_wiped": wipe_metadata,
                "destructive_redaction": True,
            },
        )

    @staticmethod
    def inspect_pii_candidates(
        data: bytes,
        *,
        max_pages: int = 200,
    ) -> dict[str, Any]:
        """Scan document text & metadata streams for Emails, Phones, Luhn Cards, Govt IDs, URLs."""
        page_count = _count_pdf_pages_or_raise(data, max_pages=max_pages)

        emails: set[str] = set()
        phones: set[str] = set()
        cards: set[str] = set()
        gov_ids: set[str] = set()
        urls: set[str] = set()
        page_hits: list[dict[str, Any]] = []

        with pdfplumber.open(io.BytesIO(data)) as pdf:
            for p_idx, page in enumerate(pdf.pages, start=1):
                txt = page.extract_text() or ""
                if not txt.strip():
                    continue
                p_emails = set(_PII_EMAIL_RE.findall(txt))
                p_phones = {
                    m.strip()
                    for m in _PII_PHONE_RE.findall(txt)
                    if 9 <= len(re.sub(r"\D", "", m)) <= 15
                }
                p_cards = {m.strip() for m in _PII_CARD_RE.findall(txt) if _is_valid_luhn(m)}
                p_gov = (
                    set(_PII_SSN_RE.findall(txt))
                    | set(_PII_PAN_RE.findall(txt))
                    | set(_PII_AADHAAR_RE.findall(txt))
                )
                p_urls = set(_PII_URL_RE.findall(txt))

                emails.update(p_emails)
                phones.update(p_phones)
                cards.update(p_cards)
                gov_ids.update(p_gov)
                urls.update(p_urls)

                hit_count = len(p_emails) + len(p_phones) + len(p_cards) + len(p_gov)
                if hit_count > 0:
                    page_hits.append({"page_number": p_idx, "sensitive_items": hit_count})

        metadata_keys: list[str] = []
        with pikepdf.open(io.BytesIO(data), suppress_warnings=True) as pdf:
            if "/Info" in pdf.trailer and isinstance(pdf.trailer["/Info"], pikepdf.Dictionary):
                metadata_keys.extend(sorted(str(k) for k in pdf.trailer["/Info"]))
            if "/Metadata" in pdf.Root:
                metadata_keys.append("/Metadata(XMP)")

        categories = {
            "emails": sorted(emails)[:50],
            "phones": sorted(phones)[:50],
            "financial_cards": sorted(cards)[:30],
            "government_ids": sorted(gov_ids)[:40],
            "urls": sorted(urls)[:50],
        }
        suggested_terms: list[str] = []
        for group_key in ("emails", "phones", "financial_cards", "government_ids"):
            suggested_terms.extend(categories[group_key])

        return {
            "page_count": page_count,
            "categories": categories,
            "metadata_keys": metadata_keys[:30],
            "page_hits": page_hits[:50],
            "suggested_terms": suggested_terms[:100],
            "total_sensitive_matches": len(suggested_terms),
            "has_metadata_risk": len(metadata_keys) > 0,
        }

    @staticmethod
    def safe_send_shield(
        data: bytes,
        *,
        recipient_purpose: str,
        scrub_pii: bool = True,
        wipe_metadata: bool = True,
        flatten: bool = True,
        output_filename: str = "safe_shared.pdf",
        max_pages: int = 200,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """1-click Safe-Send: PII scrub + dated recipient watermark + metadata wipe + flatten."""
        from app.engines.pdf.forms_and_sign import PDFFormsAndSignService
        from app.engines.pdf.optimize_repair import PDFOptimizeService

        cleaned_purpose = " ".join(recipient_purpose.split()).strip()
        if len(cleaned_purpose) < 3 or len(cleaned_purpose) > 120:
            raise BadRequestError(
                "Recipient / Purpose label must be 3..120 characters.",
                code="INVALID_PURPOSE_LABEL",
            )

        page_count = _count_pdf_pages_or_raise(data, max_pages=max_pages)
        working = data
        pii_scrubbed = 0

        if scrub_pii:
            pii_info = PDFSecurityService.inspect_pii_candidates(working, max_pages=max_pages)
            terms = list(pii_info.get("suggested_terms") or [])
            if terms:
                redacted_art, red_meta = PDFSecurityService.redact_pdf(
                    working,
                    terms=terms,
                    wipe_metadata=wipe_metadata,
                    output_filename=output_filename,
                    max_pages=max_pages,
                )
                working = redacted_art.data
                pii_scrubbed = int(red_meta.get("matched_words_count", 0))

        date_stamp = datetime.now(UTC).strftime("%Y-%m-%d")
        watermark_label = f"COPY ONLY FOR: {cleaned_purpose.upper()} ({date_stamp})"
        wm_art, _wm_meta = PDFFormsAndSignService.watermark_or_number_pdf(
            working,
            mode="watermark",
            text_value=watermark_label,
            output_filename=output_filename,
            max_pages=max_pages,
        )
        working = wm_art.data

        if wipe_metadata:
            san_art, _san_meta = PDFSecurityService.sanitize_pdf(
                working,
                strip_javascript=True,
                strip_embedded_files=True,
                strip_metadata=True,
                output_filename=output_filename,
                max_pages=max_pages,
            )
            working = san_art.data

        if flatten:
            flat_art, _f_meta = PDFOptimizeService.flatten_pdf(
                working,
                mode="visual",
                dpi=150,
                output_filename=output_filename,
                max_pages=max_pages,
            )
            working = flat_art.data

        stem = Path(output_filename).stem or "safe_shared"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=working,
                page_count=page_count,
            ),
            {
                "watermark_text": watermark_label,
                "pii_scrubbed_matches": pii_scrubbed,
                "metadata_wiped": wipe_metadata,
                "flattened_immutable": flatten,
                "page_count": page_count,
            },
        )
