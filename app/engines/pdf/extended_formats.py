"""Pure Python converters for OpenDocument, RTF, EPUB, Apple Pages, HWPX/HWP, and ZIP bundles."""

from __future__ import annotations

import html
import io
import logging
import posixpath
import re
import struct
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as SafeET
import pypdf
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (
    Flowable,
    PageBreak,
    Paragraph,
    Spacer,
    Table,
)

from app.core.exceptions import BadRequestError, UnprocessableDocumentError
from app.engines.pdf.operations import GeneratedArtifact, make_artifact

logger = logging.getLogger(__name__)

_MAX_ZIP_ENTRIES = 80
_MAX_ZIP_MEMBER_BYTES = 30 * 1024 * 1024
_MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024

_ODF_TEXT_NS = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
_ODF_TABLE_NS = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
_ODF_DRAW_NS = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
_RTF_SKIP_DESTS = frozenset(
    {
        "fonttbl",
        "colortbl",
        "stylesheet",
        "pict",
        "object",
        "info",
        "header",
        "footer",
        "headerl",
        "headerr",
        "headerf",
        "footerl",
        "footerr",
        "footerf",
        "footnote",
        "themedata",
        "colorschememapping",
        "latentstyles",
        "datastore",
        "xmlnstbl",
    }
)


def _safe_zip_open(data: bytes, *, invalid_code: str = "INVALID_ARCHIVE") -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except Exception as exc:
        raise UnprocessableDocumentError(
            "Invalid or corrupted ZIP/container document structure.",
            code=invalid_code,
        ) from exc

    total_uncompressed = 0
    infos = zf.infolist()
    if len(infos) > 500:
        zf.close()
        raise BadRequestError(
            "Archive contains too many internal entries (> 500).",
            code="ARCHIVE_ENTRY_LIMIT_EXCEEDED",
        )
    for info in infos:
        if info.flag_bits & 0x1:
            zf.close()
            raise UnprocessableDocumentError(
                "Password-encrypted or DRM-protected archive is not supported.",
                code="ENCRYPTED_ARCHIVE_UNSUPPORTED",
            )
        norm = posixpath.normpath(info.filename.replace("\\", "/"))
        if norm.startswith(("/", "../")) or norm == "..":
            zf.close()
            raise BadRequestError(
                "Unsafe path traversal entry detected inside archive.",
                code="UNSAFE_ARCHIVE_PATH",
            )
        total_uncompressed += max(0, int(info.file_size))
        if info.file_size > _MAX_ZIP_MEMBER_BYTES or total_uncompressed > _MAX_ZIP_TOTAL_BYTES:
            zf.close()
            raise BadRequestError(
                "Archive uncompressed payload exceeds safe worker limit (64 MiB).",
                code="ARCHIVE_TOO_LARGE",
            )
    return zf


def _safe_read_member(zf: zipfile.ZipFile, member_name: str) -> bytes:
    info = zf.getinfo(member_name)
    if info.file_size > _MAX_ZIP_MEMBER_BYTES:
        raise BadRequestError("Archive member exceeds maximum size.", code="ARCHIVE_TOO_LARGE")
    return zf.read(member_name)


def _xml_itertext_clean(elem: Any) -> str:
    return " ".join("".join(elem.itertext()).split()).strip()


def convert_odt_to_flowables(
    data: bytes,
    *,
    body_style: ParagraphStyle,
    heading_style: ParagraphStyle,
    build_table_style: Callable[[], Any],
) -> list[Flowable]:
    """Parse OpenDocument Text (.odt) XML into ReportLab headings, lists, and tables."""
    flowables: list[Flowable] = []
    with _safe_zip_open(data, invalid_code="INVALID_ODT") as zf:
        if "content.xml" not in zf.namelist():
            raise UnprocessableDocumentError(
                "Invalid ODT: missing content.xml.", code="INVALID_ODT"
            )
        root = SafeET.fromstring(_safe_read_member(zf, "content.xml"))

    for node in root.iter():
        if node.tag == f"{{{_ODF_TEXT_NS}}}h":
            txt = _xml_itertext_clean(node)
            if txt:
                flowables.append(Paragraph(html.escape(txt), heading_style))
        elif node.tag == f"{{{_ODF_TEXT_NS}}}p":
            txt = _xml_itertext_clean(node)
            if txt:
                flowables.append(Paragraph(html.escape(txt), body_style))
        elif node.tag == f"{{{_ODF_TABLE_NS}}}table":
            rows: list[list[Flowable]] = []
            for row_el in node.findall(f"{{{_ODF_TABLE_NS}}}table-row")[:400]:
                cells: list[Flowable] = []
                for cell_el in row_el.findall(f"{{{_ODF_TABLE_NS}}}table-cell")[:12]:
                    txt = _xml_itertext_clean(cell_el)
                    rep_attr = f"{{{_ODF_TABLE_NS}}}number-columns-repeated"
                    rep = int(cell_el.attrib.get(rep_attr, "1"))
                    count = min(max(1, rep), max(1, 12 - len(cells)))
                    for _ in range(count if txt else 1):
                        cells.append(Paragraph(html.escape(txt[:160]), body_style))
                        if len(cells) >= 12:
                            break
                if any(cells):
                    rows.append(cells)
            if rows:
                max_c = max(len(r) for r in rows)
                padded = [r + [Paragraph("", body_style)] * (max_c - len(r)) for r in rows]
                tbl = Table(padded, repeatRows=1)
                tbl.setStyle(build_table_style())
                flowables.extend([Spacer(1, 5), tbl, Spacer(1, 8)])
    return flowables


def convert_ods_to_flowables(
    data: bytes,
    *,
    body_style: ParagraphStyle,
    heading_style: ParagraphStyle,
    build_table_style: Callable[[], Any],
) -> list[Flowable]:
    """Parse OpenDocument Spreadsheet (.ods) XML sheets into multi-page styled PDF tables."""
    flowables: list[Flowable] = []
    with _safe_zip_open(data, invalid_code="INVALID_ODS") as zf:
        if "content.xml" not in zf.namelist():
            raise UnprocessableDocumentError(
                "Invalid ODS: missing content.xml.", code="INVALID_ODS"
            )
        root = SafeET.fromstring(_safe_read_member(zf, "content.xml"))

    sheets = list(root.iter(f"{{{_ODF_TABLE_NS}}}table"))
    for idx, sheet in enumerate(sheets):
        sheet_name = sheet.attrib.get(f"{{{_ODF_TABLE_NS}}}name") or f"Sheet {idx + 1}"
        if idx > 0:
            flowables.append(PageBreak())
        flowables.append(Paragraph(f"Sheet: {html.escape(sheet_name)}", heading_style))
        rows: list[list[Flowable]] = []
        for row_el in sheet.findall(f"{{{_ODF_TABLE_NS}}}table-row")[:500]:
            row_vals: list[str] = []
            for cell_el in row_el.findall(f"{{{_ODF_TABLE_NS}}}table-cell"):
                if len(row_vals) >= 12:
                    break
                txt = _xml_itertext_clean(cell_el)
                rep_attr = f"{{{_ODF_TABLE_NS}}}number-columns-repeated"
                rep = int(cell_el.attrib.get(rep_attr, "1"))
                repeat_count = min(max(1, rep), 12 - len(row_vals))
                if txt or repeat_count <= 4:
                    row_vals.extend([txt[:120]] * repeat_count)
                else:
                    row_vals.append("")
            if any(row_vals):
                rows.append([Paragraph(html.escape(v), body_style) for v in row_vals[:12]])
        if rows:
            max_c = max(len(r) for r in rows)
            padded = [r + [Paragraph("", body_style)] * (max_c - len(r)) for r in rows]
            tbl = Table(padded, repeatRows=1)
            tbl.setStyle(build_table_style())
            flowables.append(tbl)
    return flowables


def convert_odp_to_flowables(
    data: bytes,
    *,
    body_style: ParagraphStyle,
    heading_style: ParagraphStyle,
) -> list[Flowable]:
    """Parse OpenDocument Presentation (.odp) XML slides cleanly."""
    flowables: list[Flowable] = []
    with _safe_zip_open(data, invalid_code="INVALID_ODP") as zf:
        if "content.xml" not in zf.namelist():
            raise UnprocessableDocumentError(
                "Invalid ODP: missing content.xml.", code="INVALID_ODP"
            )
        root = SafeET.fromstring(_safe_read_member(zf, "content.xml"))

    for s_idx, page_el in enumerate(root.iter(f"{{{_ODF_DRAW_NS}}}page"), start=1):
        if s_idx > 1:
            flowables.append(PageBreak())
        slide_title = page_el.attrib.get(f"{{{_ODF_DRAW_NS}}}name") or f"Slide {s_idx}"
        flowables.append(Paragraph(html.escape(slide_title), heading_style))
        for p_el in page_el.iter(f"{{{_ODF_TEXT_NS}}}p"):
            txt = _xml_itertext_clean(p_el)
            if txt:
                flowables.append(Paragraph(html.escape(txt), body_style))
    return flowables


def convert_rtf_to_flowables(
    data: bytes,
    *,
    body_style: ParagraphStyle,
) -> list[Flowable]:
    """Decode pure RTF text, hex bytes, Unicode escapes, and paragraphs cleanly into PDF."""
    raw = data.decode("latin-1", errors="ignore")
    if "{\\rtf" not in raw[:64].lower():
        raise UnprocessableDocumentError(
            "File does not start with valid RTF header.", code="INVALID_RTF"
        )

    stack: list[tuple[int, bool]] = []
    uc_skip = 1
    skip_group = False
    hex_chars_pending = 0
    out: list[str] = []
    i = 0
    n = len(raw)

    while i < n:
        ch = raw[i]
        if ch == "{":
            stack.append((uc_skip, skip_group))
            i += 1
            continue
        if ch == "}":
            if stack:
                uc_skip, skip_group = stack.pop()
            i += 1
            continue
        if ch in "\r\n":
            i += 1
            continue
        if ch == "\\":
            i += 1
            if i >= n:
                break
            nxt = raw[i]
            if nxt in "\\{}":
                if not skip_group and hex_chars_pending == 0:
                    out.append(nxt)
                elif hex_chars_pending > 0:
                    hex_chars_pending -= 1
                i += 1
                continue
            if nxt == "*":
                skip_group = True
                i += 1
                continue
            if nxt == "'":
                if i + 2 < n and not skip_group:
                    try:
                        byte_val = int(raw[i + 1 : i + 3], 16)
                        out.append(bytes([byte_val]).decode("cp1252", errors="replace"))
                    except ValueError:
                        pass
                i += 3
                continue
            if nxt in "~":
                if not skip_group:
                    out.append(" ")
                i += 1
                continue
            if nxt in "-_":
                if not skip_group and nxt == "_":
                    out.append("-")
                i += 1
                continue

            word_start = i
            while i < n and raw[i].isalpha():
                i += 1
            word = raw[word_start:i]
            param_str = ""
            if i < n and (raw[i] == "-" or raw[i].isdigit()):
                p_start = i
                if raw[i] == "-":
                    i += 1
                while i < n and raw[i].isdigit():
                    i += 1
                param_str = raw[p_start:i]
            if i < n and raw[i] == " ":
                i += 1

            if word in _RTF_SKIP_DESTS:
                skip_group = True
            elif word == "uc" and param_str:
                uc_skip = max(0, int(param_str))
            elif word == "u" and param_str:
                if not skip_group:
                    codepoint = int(param_str)
                    if codepoint < 0:
                        codepoint += 65536
                    if 0 <= codepoint <= 0x10FFFF:
                        out.append(chr(codepoint))
                hex_chars_pending = uc_skip
            elif not skip_group:
                if word in {"par", "line", "page", "row"}:
                    out.append("\n")
                elif word == "tab":
                    out.append("    ")
            continue

        if hex_chars_pending > 0:
            hex_chars_pending -= 1
            i += 1
            continue
        if not skip_group:
            out.append(ch)
        i += 1

    flowables: list[Flowable] = []
    for line in "".join(out).splitlines():
        cleaned = line.strip()
        if cleaned:
            flowables.append(Paragraph(html.escape(cleaned), body_style))
        else:
            flowables.append(Spacer(1, 5))
    return flowables


def convert_epub_to_flowables(
    data: bytes,
    *,
    html_to_flowables_fn: Callable[[str], tuple[list[Flowable], str]],
    body_style: ParagraphStyle,
    heading_style: ParagraphStyle,
) -> list[Flowable]:
    """Extract spine XHTML chapters from an unencrypted EPUB book into PDF flowables."""
    with _safe_zip_open(data, invalid_code="INVALID_EPUB") as zf:
        names = set(zf.namelist())
        if "META-INF/encryption.xml" in names:
            raise UnprocessableDocumentError(
                "DRM-encrypted EPUB files cannot be converted.",
                code="DRM_EPUB_UNSUPPORTED",
            )
        if "META-INF/container.xml" not in names:
            raise UnprocessableDocumentError(
                "Invalid EPUB: missing META-INF/container.xml.",
                code="INVALID_EPUB",
            )
        container_root = SafeET.fromstring(_safe_read_member(zf, "META-INF/container.xml"))
        rootfile_path: str | None = None
        for el in container_root.iter():
            if el.tag.endswith("rootfile") and "full-path" in el.attrib:
                rootfile_path = el.attrib["full-path"]
                break
        if not rootfile_path or rootfile_path not in names:
            raise UnprocessableDocumentError("Invalid EPUB OPF rootfile.", code="INVALID_EPUB")

        opf_root = SafeET.fromstring(_safe_read_member(zf, rootfile_path))
        opf_dir = posixpath.dirname(rootfile_path)
        manifest: dict[str, tuple[str, str]] = {}
        title_text = ""
        for el in opf_root.iter():
            local = el.tag.rsplit("}", 1)[-1]
            if local == "title" and el.text and not title_text:
                title_text = el.text.strip()
            elif local == "item":
                item_id = el.attrib.get("id", "")
                href = el.attrib.get("href", "")
                mtype = el.attrib.get("media-type", "")
                if item_id and href:
                    joined = posixpath.normpath(posixpath.join(opf_dir, href)) if opf_dir else href
                    manifest[item_id] = (joined, mtype)

        spine_hrefs: list[str] = []
        for el in opf_root.iter():
            if el.tag.rsplit("}", 1)[-1] == "itemref":
                idref = el.attrib.get("idref", "")
                entry = manifest.get(idref)
                if entry and entry[0] in names:
                    spine_hrefs.append(entry[0])

        if not spine_hrefs:
            spine_hrefs = sorted(
                path for path in names if path.lower().endswith((".xhtml", ".html", ".htm"))
            )

        flowables: list[Flowable] = []
        if title_text:
            flowables.append(Paragraph(html.escape(title_text), heading_style))
            flowables.append(Spacer(1, 10))

        for c_idx, chapter_path in enumerate(spine_hrefs[:150]):
            if c_idx > 0:
                flowables.append(PageBreak())
            chapter_html = _safe_read_member(zf, chapter_path).decode("utf-8", errors="replace")
            chap_flows, _t = html_to_flowables_fn(chapter_html)
            flowables.extend(chap_flows)

        if not flowables:
            flowables.append(Paragraph("Empty EPUB content.", body_style))
        return flowables


def convert_pages_archive(
    data: bytes,
    *,
    output_filename: str,
    max_pages: int,
    body_style: ParagraphStyle,
    heading_style: ParagraphStyle,
    render_flowables_fn: Callable[..., tuple[bytes, int]],
) -> tuple[GeneratedArtifact, dict[str, Any]]:
    """Extract embedded QuickLook PDF preview or readable XML from Apple iWork .pages."""
    stem = Path(output_filename).stem or "pages_converted"
    with _safe_zip_open(data, invalid_code="INVALID_PAGES") as zf:
        preview_member = next(
            (
                n
                for n in zf.namelist()
                if n.lower().endswith(("quicklook/preview.pdf", "preview.pdf"))
            ),
            None,
        )
        if preview_member:
            pdf_bytes = _safe_read_member(zf, preview_member)
            reader = pypdf.PdfReader(io.BytesIO(pdf_bytes), strict=False)
            page_count = len(reader.pages)
            if page_count > max_pages:
                raise BadRequestError(
                    f"Converted Pages document has {page_count} pages, exceeding limit.",
                    code="PDF_PAGE_LIMIT_EXCEEDED",
                )
            return (
                make_artifact(
                    filename=f"{stem}.pdf",
                    mime_type="application/pdf",
                    data=pdf_bytes,
                    page_count=page_count,
                ),
                {
                    "source_format": "pages",
                    "page_count": page_count,
                    "engine_used": "iwork-quicklook-preview-pdf",
                },
            )

        flowables: list[Flowable] = []
        for candidate in zf.namelist():
            if candidate.lower().endswith(".xml"):
                try:
                    xml_root = SafeET.fromstring(_safe_read_member(zf, candidate))
                    for el in xml_root.iter():
                        if el.text and len(el.text.strip()) >= 2:
                            flowables.append(Paragraph(html.escape(el.text.strip()), body_style))
                except Exception as exc:
                    logger.debug("Skipped non-text XML in Pages archive: %s", type(exc).__name__)

    if not flowables:
        raise UnprocessableDocumentError(
            "Apple .pages file lacks embedded QuickLook/Preview.pdf or XML text. "
            "Export with Preview enabled in Pages or save as DOCX/PDF.",
            code="PAGES_PREVIEW_MISSING",
        )
    flowables.insert(0, Paragraph("Apple Pages Extracted Content", heading_style))
    out_bytes, page_count = render_flowables_fn(flowables, title=stem, max_pages=max_pages)
    return (
        make_artifact(
            filename=f"{stem}.pdf",
            mime_type="application/pdf",
            data=out_bytes,
            page_count=page_count,
        ),
        {
            "source_format": "pages",
            "page_count": page_count,
            "engine_used": "python-xml-fallback",
        },
    )


def _extract_ole2_prvtext(data: bytes) -> str | None:
    """Minimal pure-Python OLE2 reader extracting PrvText (UTF-16LE) preview stream from .hwp."""
    if len(data) < 512 or data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return None
    sector_shift = struct.unpack_from("<H", data, 30)[0]
    sector_size = 1 << max(9, min(12, sector_shift))
    first_dir_sec = struct.unpack_from("<I", data, 48)[0]

    fat_secs: list[int] = []
    for idx in range(109):
        sec = struct.unpack_from("<i", data, 76 + idx * 4)[0]
        if sec >= 0:
            fat_secs.append(sec)

    fat: list[int] = []
    for sec in fat_secs:
        off = (sec + 1) * sector_size
        if off + sector_size <= len(data):
            fat.extend(struct.unpack_from(f"<{sector_size // 4}i", data, off))

    def read_chain(start_sec: int, max_secs: int = 2000) -> bytes:
        chunks: list[bytes] = []
        cur = start_sec
        seen: set[int] = set()
        while 0 <= cur < len(fat) and cur not in seen and len(seen) < max_secs:
            seen.add(cur)
            off = (cur + 1) * sector_size
            if off + sector_size > len(data):
                break
            chunks.append(data[off : off + sector_size])
            cur = fat[cur]
        return b"".join(chunks)

    dir_bytes = read_chain(first_dir_sec)
    for pos in range(0, len(dir_bytes) - 127, 128):
        name_len = struct.unpack_from("<H", dir_bytes, pos + 64)[0]
        raw_name = dir_bytes[pos : pos + min(64, max(0, name_len - 2))]
        entry_name = raw_name.decode("utf-16-le", errors="ignore")
        if entry_name == "PrvText":
            start_s = struct.unpack_from("<I", dir_bytes, pos + 116)[0]
            size = struct.unpack_from("<I", dir_bytes, pos + 120)[0]
            if size >= 4096:
                stream_bytes = read_chain(start_s)[:size]
                return stream_bytes.decode("utf-16-le", errors="ignore").strip()
            # Fallback check when smaller preview sits in regular chain
            stream_bytes = read_chain(start_s)
            if stream_bytes:
                decoded = stream_bytes[:size].decode("utf-16-le", errors="ignore").strip()
                if any(ch.isalnum() for ch in decoded):
                    return decoded
    return None


def convert_hwp_to_flowables(
    data: bytes,
    *,
    ext: str,
    body_style: ParagraphStyle,
    heading_style: ParagraphStyle,
) -> tuple[list[Flowable], str]:
    """Extract readable text paragraphs from Hangul .hwpx XML or .hwp PrvText stream."""
    flowables: list[Flowable] = []
    if ext == "hwpx" or data[:2] == b"PK":
        with _safe_zip_open(data, invalid_code="INVALID_HWPX") as zf:
            sections = sorted(
                n
                for n in zf.namelist()
                if re.match(r"^Contents/section\d+\.xml$", n, re.IGNORECASE)
            )
            if not sections:
                raise UnprocessableDocumentError(
                    "Invalid HWPX: missing section XML.", code="INVALID_HWPX"
                )
            flowables.append(Paragraph("Hangul Document (.hwpx)", heading_style))
            for sec in sections[:100]:
                root = SafeET.fromstring(_safe_read_member(zf, sec))
                for el in root.iter():
                    if el.tag.rsplit("}", 1)[-1] == "t" and el.text and el.text.strip():
                        flowables.append(Paragraph(html.escape(el.text.strip()), body_style))
        return flowables, "python-hwpx-xml"

    prv_text = _extract_ole2_prvtext(data)
    if prv_text:
        flowables.append(Paragraph("Hangul Document Preview Text (.hwp)", heading_style))
        for line in prv_text.splitlines():
            clean = line.strip()
            if clean:
                flowables.append(Paragraph(html.escape(clean), body_style))
        return flowables, "python-ole-prvtext"

    raise UnprocessableDocumentError(
        "Legacy binary .hwp without PrvText requires LibreOffice HWP filter or .hwpx export.",
        code="HWP_UNSUPPORTED_BINARY",
    )


def convert_zip_archive_to_pdf(
    data: bytes,
    *,
    office_fn: Callable[..., tuple[GeneratedArtifact, dict[str, Any]]],
    markup_fn: Callable[..., tuple[GeneratedArtifact, dict[str, Any]]],
    images_fn: Callable[..., tuple[GeneratedArtifact, dict[str, Any]]],
    render_flowables_fn: Callable[..., tuple[bytes, int]],
    output_filename: str = "archive_bundle.pdf",
    max_pages: int = 500,
) -> tuple[GeneratedArtifact, dict[str, Any]]:
    """Safely extract supported documents/images inside a ZIP and merge into one PDF."""
    styles = getSampleStyleSheet()
    heading_style = ParagraphStyle(
        "ZipH1", parent=styles["Heading2"], fontSize=13, leading=18, spaceAfter=8
    )
    body_style = ParagraphStyle(
        "ZipBody", parent=styles["Normal"], fontSize=9.5, leading=13, spaceAfter=4
    )

    office_exts = {
        "docx",
        "xlsx",
        "pptx",
        "odt",
        "ods",
        "odp",
        "rtf",
        "epub",
        "pages",
        "hwpx",
        "hwp",
    }
    markup_exts = {"txt", "md", "markdown", "csv", "html", "htm", "svg"}
    image_exts = {"jpg", "jpeg", "png", "webp", "bmp"}

    pdf_chunks: list[tuple[str, bytes, int]] = []
    skipped: list[str] = []

    with _safe_zip_open(data, invalid_code="INVALID_ZIP") as zf:
        members = [
            info
            for info in sorted(zf.infolist(), key=lambda x: x.filename.lower())
            if not info.is_dir() and not posixpath.basename(info.filename).startswith("._")
        ]
        if len(members) > _MAX_ZIP_ENTRIES:
            raise BadRequestError(
                f"ZIP archive contains {len(members)} files, exceeding cap ({_MAX_ZIP_ENTRIES}).",
                code="ARCHIVE_ENTRY_LIMIT_EXCEEDED",
            )
        for info in members:
            ext = Path(info.filename).suffix.lower().lstrip(".")
            member_bytes = _safe_read_member(zf, info.filename)
            try:
                if ext == "pdf":
                    r = pypdf.PdfReader(io.BytesIO(member_bytes), strict=False)
                    if not r.is_encrypted and len(r.pages) > 0:
                        pdf_chunks.append((info.filename, member_bytes, len(r.pages)))
                    else:
                        skipped.append(f"{info.filename} (encrypted/empty PDF)")
                elif ext in image_exts:
                    art, _m = images_fn(
                        [member_bytes], output_filename="img.pdf", max_pages=max_pages
                    )
                    pdf_chunks.append((info.filename, art.data, int(art.page_count or 1)))
                elif ext in markup_exts:
                    art, _m = markup_fn(
                        member_bytes,
                        source_format=ext,
                        output_filename="doc.pdf",
                        max_pages=max_pages,
                    )
                    pdf_chunks.append((info.filename, art.data, int(art.page_count or 1)))
                elif ext in office_exts:
                    art, _m = office_fn(
                        member_bytes,
                        source_format=ext,
                        output_filename="off.pdf",
                        max_pages=max_pages,
                    )
                    pdf_chunks.append((info.filename, art.data, int(art.page_count or 1)))
                else:
                    skipped.append(info.filename)
            except Exception as exc:
                logger.debug("ZIP entry skipped (%s): %s", info.filename, type(exc).__name__)
                skipped.append(info.filename)

    if not pdf_chunks:
        raise UnprocessableDocumentError(
            "ZIP archive contained no supported readable files (PDF, images, TXT, CSV, HTML, "
            "Office, ODT/ODS/ODP, RTF, EPUB).",
            code="ZIP_NO_CONVERTIBLE_FILES",
        )

    cover_flows: list[Flowable] = [
        Paragraph("ZIP Archive Combined PDF Index", heading_style),
        Paragraph(f"Merged {len(pdf_chunks)} supported archive file(s):", body_style),
        Spacer(1, 6),
    ]
    running_page = 2
    for name, _b, pg_cnt in pdf_chunks:
        cover_flows.append(
            Paragraph(
                f"&bull; <b>{html.escape(name)}</b> &mdash; {pg_cnt} page(s) "
                f"(starts page {running_page})",
                body_style,
            )
        )
        running_page += pg_cnt
    if skipped:
        cover_flows.append(Spacer(1, 8))
        skipped_text = html.escape(", ".join(skipped[:10]))
        cover_flows.append(
            Paragraph(
                f"Skipped unsupported entries ({len(skipped)}): {skipped_text}",
                body_style,
            )
        )

    cover_bytes, _cp = render_flowables_fn(cover_flows, title="Archive Index", max_pages=20)
    writer = pypdf.PdfWriter()
    for p in pypdf.PdfReader(io.BytesIO(cover_bytes), strict=False).pages:
        writer.add_page(p)
    for _name, chunk_bytes, _pg_cnt in pdf_chunks:
        for p in pypdf.PdfReader(io.BytesIO(chunk_bytes), strict=False).pages:
            if len(writer.pages) >= max_pages:
                break
            writer.add_page(p)

    out_buf = io.BytesIO()
    writer.write(out_buf)
    stem = Path(output_filename).stem or "archive_bundle"
    return (
        make_artifact(
            filename=f"{stem}.pdf",
            mime_type="application/pdf",
            data=out_buf.getvalue(),
            page_count=len(writer.pages),
        ),
        {
            "converted_files": len(pdf_chunks),
            "skipped_files": len(skipped),
            "page_count": len(writer.pages),
        },
    )
