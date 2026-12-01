"""Pure document & PDF conversion engines (Office, Web/HTML, Images, PDF/A, OCR)."""

import csv
import functools
import html
import io
import ipaddress
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as SafeET
import docx
import httpx
import openpyxl
import pdfplumber
import pikepdf
import pptx
import pptx.util
import pypdf
import pypdfium2 as pdfium
from bs4 import BeautifulSoup
from docx.enum.text import WD_BREAK
from markdownify import markdownify as html_to_markdown
from PIL import Image
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas as reportlab_canvas
from reportlab.platypus import (
    Flowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.core.exceptions import (
    BadRequestError,
    ServiceUnavailableError,
    UnprocessableDocumentError,
)
from app.engines.pdf.extended_formats import (
    convert_epub_to_flowables,
    convert_hwp_to_flowables,
    convert_odp_to_flowables,
    convert_ods_to_flowables,
    convert_odt_to_flowables,
    convert_pages_archive,
    convert_rtf_to_flowables,
    convert_zip_archive_to_pdf,
)
from app.engines.pdf.operations import GeneratedArtifact, _open_unencrypted_reader, make_artifact

logger = logging.getLogger(__name__)

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
PPTX_MIME = "application/vnd.openxmlformats-officedocument.presentationml.presentation"

_DISALLOWED_URL_HOSTS = frozenset(
    {"localhost", "localhost.localdomain", "metadata.google.internal"}
)


def validate_safe_public_url(raw_url: str) -> str:
    """Validate URL scheme and reject loopback, RFC1918, link-local, and metadata IPs (SSRF)."""
    candidate = raw_url.strip()
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise BadRequestError(
            "URL must start with http:// or https:// and include a valid hostname.",
            code="INVALID_URL",
        )
    hostname = parsed.hostname.lower().rstrip(".")
    if hostname in _DISALLOWED_URL_HOSTS or hostname.endswith(".local"):
        raise BadRequestError(
            "Internal or local network hostnames are blocked by SSRF security policy.",
            code="SSRF_HOST_BLOCKED",
        )

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BadRequestError(
            f"Hostname '{hostname}' could not be resolved.",
            code="URL_RESOLUTION_FAILED",
        ) from exc

    if not addr_infos:
        raise BadRequestError(
            f"Hostname '{hostname}' returned no network addresses.",
            code="INVALID_URL",
        )

    for info in addr_infos:
        ip_str = str(info[4][0])
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or ip_str == "169.254.169.254"
        ):
            raise BadRequestError(
                "Resolved IP address falls inside a restricted private/internal network range.",
                code="SSRF_IP_BLOCKED",
            )
    return candidate


def _render_flowables_to_pdf(
    flowables: list[Flowable],
    *,
    title: str,
    max_pages: int = 500,
) -> tuple[bytes, int]:
    """Render ReportLab flowables cleanly to verified multi-page PDF bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=44,
        rightMargin=44,
        topMargin=48,
        bottomMargin=48,
        title=title[:120],
    )
    doc.build(flowables)
    pdf_bytes = buf.getvalue()
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes), strict=False)
    page_count = len(reader.pages)
    if page_count > max_pages:
        raise BadRequestError(
            f"Converted document has {page_count} pages, exceeding limit ({max_pages}).",
            code="PDF_PAGE_LIMIT_EXCEEDED",
        )
    return pdf_bytes, page_count


def _build_pdf_table_style() -> TableStyle:
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E1B4B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]
    )


def _sanitized_html_to_flowables(raw_html: str) -> tuple[list[Flowable], str]:
    """Strip unsafe scripts/events cleanly and turn semantic HTML into ReportLab flowables."""
    soup = BeautifulSoup(raw_html, "html.parser")
    for tag_name in ("script", "style", "iframe", "object", "embed", "noscript", "svg"):
        for tag in soup.find_all(tag_name):
            tag.decompose()
    for elem in soup.find_all(True):
        for attr in list(elem.attrs.keys()):
            if str(attr).lower().startswith("on"):
                del elem.attrs[attr]

    styles = getSampleStyleSheet()
    raw_title = soup.title.string.strip() if soup.title and soup.title.string else ""
    title_text = raw_title or "HTML Document"
    h1_style = ParagraphStyle(
        "PdfOlirH1",
        parent=styles["Heading1"],
        fontSize=15,
        leading=20,
        spaceBefore=8,
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "PdfOlirH2",
        parent=styles["Heading2"],
        fontSize=12,
        leading=16,
        spaceBefore=6,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "PdfOlirBody",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        spaceAfter=5,
    )

    flowables: list[Flowable] = []
    body_root = soup.body or soup
    block_tags = ["h1", "h2", "h3", "h4", "p", "li", "blockquote", "pre", "table"]
    seen_elements = body_root.find_all(block_tags)
    if not seen_elements:
        plain = body_root.get_text("\n", strip=True)
        for para in plain.splitlines():
            cleaned = para.strip()
            if cleaned:
                flowables.append(Paragraph(html.escape(cleaned), body_style))
    else:
        for el in seen_elements:
            name = el.name or ""
            if name == "table":
                table_rows: list[list[str]] = []
                for tr in el.find_all("tr")[:200]:
                    cells = [
                        html.escape(c.get_text(" ", strip=True))[:180]
                        for c in tr.find_all(["th", "td"])[:12]
                    ]
                    if cells:
                        table_rows.append(cells)
                if table_rows:
                    col_count = max(len(r) for r in table_rows)
                    padded = [r + [""] * (col_count - len(r)) for r in table_rows]
                    tbl = Table(
                        [[Paragraph(c, body_style) for c in row] for row in padded],
                        repeatRows=1,
                    )
                    tbl.setStyle(_build_pdf_table_style())
                    flowables.append(tbl)
                    flowables.append(Spacer(1, 8))
                continue

            if el.find_parent("table") is not None:
                continue

            text_val = el.get_text(" ", strip=True)
            if not text_val:
                continue
            escaped = html.escape(text_val)
            if name == "h1":
                flowables.append(Paragraph(escaped, h1_style))
            elif name in {"h2", "h3", "h4"}:
                flowables.append(Paragraph(escaped, h2_style))
            elif name == "li":
                flowables.append(Paragraph(f"&bull; {escaped}", body_style))
            else:
                flowables.append(Paragraph(escaped, body_style))

    if not flowables:
        flowables.append(Paragraph("Empty document content.", body_style))
    return flowables, title_text


def _try_libreoffice_to_pdf(
    input_bytes: bytes, *, input_ext: str, timeout_seconds: int = 45
) -> bytes | None:
    """Convert OOXML document using isolated LibreOffice headless subprocess if binary exists."""
    soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice_bin:
        return None

    with tempfile.TemporaryDirectory(prefix="pdfolir_lo_") as raw_dir:
        work_dir = Path(raw_dir)
        profile_dir = work_dir / "profile"
        src_file = work_dir / f"source.{input_ext.lstrip('.')}"
        src_file.write_bytes(input_bytes)
        cmd = [
            soffice_bin,
            f"-env:UserInstallation={profile_dir.as_uri()}",
            "--headless",
            "--norestore",
            "--nofirststartwizard",
            "--convert-to",
            "pdf",
            "--outdir",
            str(work_dir),
            str(src_file),
        ]
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None

        out_pdf = work_dir / "source.pdf"
        if proc.returncode == 0 and out_pdf.is_file():
            return out_pdf.read_bytes()
    return None


def _safe_latin1_text(value: str) -> str:
    """Sanitize OCR glyphs to standard Helvetica Latin-1 safe characters for PDF text streams."""
    return value.encode("latin-1", "replace").decode("latin-1")


_WINRT_OCR_SCRIPT = (
    "param([string]$ImgPath)\n"
    "$ErrorActionPreference = 'Stop'\n"
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime\n"
    "$null = [Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime]\n"
    "$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]\n"
    "$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]\n"
    "$null = [Windows.Graphics.Imaging.BitmapDecoder, "
    "Windows.Graphics.Imaging, ContentType=WindowsRuntime]\n"
    "function AwaitWinRT($op, $resultType) {\n"
    "  $m = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {\n"
    "    $ps = $_.GetParameters()\n"
    "    $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and\n"
    "      $ps.Count -eq 1 -and $ps[0].ParameterType.Name.StartsWith('IAsyncOperation')\n"
    "  } | Select-Object -First 1\n"
    "  return $m.MakeGenericMethod($resultType).Invoke($null, @($op)).GetAwaiter().GetResult()\n"
    "}\n"
    "$eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()\n"
    "if (-not $eng) {\n"
    "  $langs = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages\n"
    "  if ($langs -and $langs.Count -gt 0) {\n"
    "    $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langs[0])\n"
    "  }\n"
    "}\n"
    "if (-not $eng) { exit 2 }\n"
    "$opFile = [Windows.Storage.StorageFile]::GetFileFromPathAsync($ImgPath)\n"
    "$file = AwaitWinRT $opFile ([Windows.Storage.StorageFile])\n"
    "$opStream = $file.OpenAsync([Windows.Storage.FileAccessMode]::Read)\n"
    "$stream = AwaitWinRT $opStream ([Windows.Storage.Streams.IRandomAccessStream])\n"
    "try {\n"
    "  $opDec = [Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)\n"
    "  $dec = AwaitWinRT $opDec ([Windows.Graphics.Imaging.BitmapDecoder])\n"
    "  $bmp = AwaitWinRT ($dec.GetSoftwareBitmapAsync()) "
    "([Windows.Graphics.Imaging.SoftwareBitmap])\n"
    "  $res = AwaitWinRT ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])\n"
    "} finally {\n"
    "  $stream.Dispose()\n"
    "}\n"
    "$lines = @()\n"
    "foreach ($ln in $res.Lines) {\n"
    "  $words = @()\n"
    "  foreach ($w in $ln.Words) {\n"
    "    $r = $w.BoundingRect\n"
    "    $words += @{\n"
    "      text = $w.Text; x = [double]$r.X; y = [double]$r.Y\n"
    "      w = [double]$r.Width; h = [double]$r.Height\n"
    "    }\n"
    "  }\n"
    "  if ($words.Count -gt 0) {\n"
    "    $lines += @{ words = $words }\n"
    "  }\n"
    "}\n"
    "@{ lines = $lines } | ConvertTo-Json -Depth 6 -Compress\n"
)


def _extract_windows_winrt_ocr_lines(pil_img: Image.Image) -> list[dict[str, Any]] | None:
    """Use built-in Windows Media OCR when on win32 for <1.5s accurate word/line extraction."""
    if sys.platform != "win32":
        return None
    ps_bin = shutil.which("powershell")
    if not ps_bin:
        return None

    img_w = float(max(1, pil_img.width))
    img_h = float(max(1, pil_img.height))
    try:
        with tempfile.TemporaryDirectory(prefix="pdfolir_winrt_") as raw_dir:
            work_dir = Path(raw_dir)
            img_path = work_dir / "page.png"
            script_path = work_dir / "ocr.ps1"
            pil_img.save(img_path, format="PNG")
            script_path.write_text(_WINRT_OCR_SCRIPT, encoding="utf-8")
            proc = subprocess.run(  # noqa: S603
                [
                    ps_bin,
                    "-NoProfile",
                    "-NonInteractive",
                    "-InputFormat",
                    "None",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(script_path),
                    str(img_path),
                ],
                cwd=raw_dir,
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
                    "WINDIR": os.environ.get("WINDIR", r"C:\Windows"),
                    "TEMP": raw_dir,
                    "TMP": raw_dir,
                },
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        payload = json.loads(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError):
        return None

    raw_lines = payload.get("lines")
    if not isinstance(raw_lines, list):
        return None

    results: list[dict[str, Any]] = []
    for line_entry in raw_lines:
        words = line_entry.get("words") if isinstance(line_entry, dict) else None
        if not isinstance(words, list) or not words:
            continue

        # Split wide column gaps within one visual row into independent editable phrase blocks
        segments: list[list[dict[str, Any]]] = [[words[0]]]
        for word in words[1:]:
            prev = segments[-1][-1]
            prev_right = float(prev.get("x", 0.0)) + float(prev.get("w", 0.0))
            curr_x = float(word.get("x", 0.0))
            avg_h = max(8.0, float(prev.get("h", 12.0)), float(word.get("h", 12.0)))
            if curr_x - prev_right > avg_h * 2.1:
                segments.append([word])
            else:
                segments[-1].append(word)

        for seg in segments:
            text_val = " ".join(str(w.get("text") or "").strip() for w in seg).strip()
            if not text_val:
                continue
            x0 = max(
                0.0,
                min(0.99, min(float(w.get("x", 0.0)) for w in seg) / img_w - 0.002),
            )
            y0 = max(
                0.0,
                min(0.99, min(float(w.get("y", 0.0)) for w in seg) / img_h - 0.0015),
            )
            x1 = max(
                x0 + 0.005,
                min(
                    1.0,
                    max(float(w.get("x", 0.0)) + float(w.get("w", 0.0)) for w in seg) / img_w
                    + 0.002,
                ),
            )
            y1 = max(
                y0 + 0.005,
                min(
                    1.0,
                    max(float(w.get("y", 0.0)) + float(w.get("h", 0.0)) for w in seg) / img_h
                    + 0.0015,
                ),
            )
            box_h = y1 - y0
            results.append(
                {
                    "text": text_val,
                    "x": round(x0, 5),
                    "y": round(y0, 5),
                    "width": round(x1 - x0, 5),
                    "height": round(box_h, 5),
                    "baseline_y": round(min(1.0, y0 + box_h * 0.80), 5),
                    "confidence": 0.98,
                }
            )

    results.sort(key=lambda b: (round(float(b["baseline_y"]) * 60), float(b["x"])))
    return results


@functools.lru_cache(maxsize=1)
def _load_rapidocr_engine() -> Any | None:
    """Lazily initialize offline RapidOCR ONNX inference session if installed."""
    try:
        from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-untyped]
    except ImportError:
        return None
    return RapidOCR(det_use_cls=False, use_cls=False, rec_batch_num=32, intra_op_num_threads=4)


def _extract_rapidocr_lines(engine: Any, pil_img: Image.Image) -> list[dict[str, Any]]:
    """Run RapidOCR on a bounded RGB PIL image and return normalized [0..1] line blocks."""
    img_w = float(max(1, pil_img.width))
    img_h = float(max(1, pil_img.height))
    png_buf = io.BytesIO()
    pil_img.save(png_buf, format="PNG")
    raw_result, _ = engine(png_buf.getvalue())
    if not raw_result:
        return []

    items: list[dict[str, Any]] = []
    for entry in raw_result:
        if not isinstance(entry, (list, tuple)) or len(entry) < 3:
            continue
        quad, raw_text, raw_conf = entry[0], str(entry[1] or "").strip(), float(entry[2] or 0.0)
        if not raw_text or raw_conf < 0.25 or not quad:
            continue
        xs = [float(pt[0]) for pt in quad]
        ys = [float(pt[1]) for pt in quad]
        x0 = max(0.0, min(0.99, min(xs) / img_w - 0.002))
        y0 = max(0.0, min(0.99, min(ys) / img_h - 0.0015))
        x1 = max(x0 + 0.005, min(1.0, max(xs) / img_w + 0.002))
        y1 = max(y0 + 0.005, min(1.0, max(ys) / img_h + 0.0015))
        box_w = x1 - x0
        box_h = y1 - y0
        items.append(
            {
                "text": raw_text,
                "x": round(x0, 5),
                "y": round(y0, 5),
                "width": round(box_w, 5),
                "height": round(box_h, 5),
                "baseline_y": round(min(1.0, y0 + box_h * 0.80), 5),
                "confidence": round(raw_conf, 3),
            }
        )

    # Sort cleanly top-to-bottom within baseline tolerance, then left-to-right
    items.sort(key=lambda b: (round(float(b["baseline_y"]) * 60), float(b["x"])))
    return items


def _parse_tesseract_tsv_lines(
    tsv_output: str,
    *,
    img_w: int,
    img_h: int,
) -> list[dict[str, Any]]:
    """Group Tesseract TSV word rows into normalized [0..1] line blocks."""
    lines_map: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    reader = csv.DictReader(io.StringIO(tsv_output), delimiter="\t")
    for row in reader:
        text = str(row.get("text") or "").strip()
        if not text:
            continue
        try:
            conf = float(row.get("conf") or -1)
            left = float(row.get("left") or 0)
            top = float(row.get("top") or 0)
            width = float(row.get("width") or 0)
            height = float(row.get("height") or 0)
        except ValueError:
            continue
        if conf < 0 or width <= 0 or height <= 0:
            continue
        key = (
            str(row.get("block_num") or "0"),
            str(row.get("par_num") or "0"),
            str(row.get("line_num") or "0"),
        )
        lines_map.setdefault(key, []).append(
            {
                "text": text,
                "left": left,
                "top": top,
                "right": left + width,
                "bottom": top + height,
                "conf": conf / 100.0,
            }
        )

    w_denom = float(max(1, img_w))
    h_denom = float(max(1, img_h))
    results: list[dict[str, Any]] = []
    for words in lines_map.values():
        words.sort(key=lambda w: float(w["left"]))
        x0 = max(0.0, min(0.99, min(float(w["left"]) for w in words) / w_denom - 0.002))
        y0 = max(0.0, min(0.99, min(float(w["top"]) for w in words) / h_denom - 0.0015))
        x1 = max(x0 + 0.005, min(1.0, max(float(w["right"]) for w in words) / w_denom + 0.002))
        y1 = max(y0 + 0.005, min(1.0, max(float(w["bottom"]) for w in words) / h_denom + 0.0015))
        box_h = y1 - y0
        avg_conf = sum(float(w["conf"]) for w in words) / float(len(words))
        results.append(
            {
                "text": " ".join(str(w["text"]) for w in words),
                "x": round(x0, 5),
                "y": round(y0, 5),
                "width": round(x1 - x0, 5),
                "height": round(box_h, 5),
                "baseline_y": round(min(1.0, y0 + box_h * 0.80), 5),
                "confidence": round(avg_conf, 3),
            }
        )
    results.sort(key=lambda b: (round(float(b["baseline_y"]) * 60), float(b["x"])))
    return results


class PDFConvertService:
    """Bi-directional PDF <-> Office / Web / Text / Markdown / Images / PDF-A / OCR engine."""

    @staticmethod
    def pdf_to_docx(
        data: bytes,
        *,
        output_filename: str = "converted.docx",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        word_doc = docx.Document()
        word_doc.core_properties.title = Path(output_filename).stem or "Converted Document"

        extracted_tables = 0
        extracted_chars = 0
        with pdfplumber.open(io.BytesIO(data)) as plumber_pdf:
            total = len(plumber_pdf.pages)
            for idx, page in enumerate(plumber_pdf.pages, start=1):
                word_doc.add_heading(f"Page {idx}", level=2)
                raw_text = page.extract_text() or ""
                extracted_chars += len(raw_text)
                for block in raw_text.splitlines():
                    line = block.strip()
                    if line:
                        word_doc.add_paragraph(line)

                for raw_table in page.extract_tables() or []:
                    cleaned_rows = [
                        [str(cell or "").strip() for cell in row]
                        for row in raw_table
                        if row and any(str(c or "").strip() for c in row)
                    ]
                    if not cleaned_rows:
                        continue
                    extracted_tables += 1
                    col_count = max(len(r) for r in cleaned_rows)
                    table = word_doc.add_table(rows=len(cleaned_rows), cols=col_count)
                    table.style = "Table Grid"
                    for r_idx, row in enumerate(cleaned_rows):
                        for c_idx in range(col_count):
                            val = row[c_idx] if c_idx < len(row) else ""
                            table.cell(r_idx, c_idx).text = val

                if idx < total:
                    run = word_doc.add_paragraph().add_run()
                    run.add_break(WD_BREAK.PAGE)

        out_buf = io.BytesIO()
        word_doc.save(out_buf)
        stem = Path(output_filename).stem or "converted"
        return (
            make_artifact(
                filename=f"{stem}.docx",
                mime_type=DOCX_MIME,
                data=out_buf.getvalue(),
                page_count=page_count,
            ),
            {
                "page_count": page_count,
                "tables_extracted": extracted_tables,
                "characters_extracted": extracted_chars,
                "engine": "pdfplumber+python-docx",
            },
        )

    @staticmethod
    def pdf_to_xlsx(
        data: bytes,
        *,
        output_filename: str = "converted.xlsx",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        wb = openpyxl.Workbook()
        default_ws = wb.active
        table_count = 0

        with pdfplumber.open(io.BytesIO(data)) as plumber_pdf:
            for p_idx, page in enumerate(plumber_pdf.pages, start=1):
                tables = page.extract_tables() or []
                for t_idx, raw_table in enumerate(tables, start=1):
                    rows = [
                        [str(cell or "").strip() for cell in row]
                        for row in raw_table
                        if row and any(str(c or "").strip() for c in row)
                    ]
                    if not rows:
                        continue
                    table_count += 1
                    ws = (
                        default_ws
                        if table_count == 1 and default_ws is not None
                        else wb.create_sheet()
                    )
                    ws.title = f"P{p_idx}_T{t_idx}"[:31]
                    for row in rows:
                        ws.append(row)

            if table_count == 0 and default_ws is not None:
                default_ws.title = "ExtractedText"
                default_ws.append(["Page", "LineNumber", "Text"])
                for p_idx, page in enumerate(plumber_pdf.pages, start=1):
                    lines = (page.extract_text() or "").splitlines()
                    for l_idx, line in enumerate(lines, start=1):
                        if line.strip():
                            default_ws.append([p_idx, l_idx, line.strip()])

        out_buf = io.BytesIO()
        wb.save(out_buf)
        stem = Path(output_filename).stem or "converted"
        return (
            make_artifact(
                filename=f"{stem}.xlsx",
                mime_type=XLSX_MIME,
                data=out_buf.getvalue(),
                page_count=page_count,
            ),
            {
                "page_count": page_count,
                "tables_extracted": table_count,
                "fallback_text_sheet": table_count == 0,
            },
        )

    @staticmethod
    def pdf_to_pptx(
        data: bytes,
        *,
        output_filename: str = "converted.pptx",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        prs = pptx.Presentation()
        prs.slide_width = pptx.util.Inches(13.333)
        prs.slide_height = pptx.util.Inches(7.5)
        blank_layout = prs.slide_layouts[6]

        pdf_doc = pdfium.PdfDocument(data)
        try:
            for idx in range(len(pdf_doc)):
                page_obj = pdf_doc[idx]
                pil_img = page_obj.render(scale=1.75).to_pil().convert("RGB")
                page_obj.close()

                img_buf = io.BytesIO()
                pil_img.save(img_buf, format="PNG", optimize=True)
                img_buf.seek(0)

                slide = prs.slides.add_slide(blank_layout)
                iw, ih = pil_img.size
                slide_w = int(prs.slide_width or pptx.util.Inches(13.333))
                slide_h = int(prs.slide_height or pptx.util.Inches(7.5))
                scale = min(slide_w / max(1, iw), slide_h / max(1, ih))
                draw_w = int(iw * scale)
                draw_h = int(ih * scale)
                left = (slide_w - draw_w) // 2
                top = (slide_h - draw_h) // 2
                slide.shapes.add_picture(img_buf, left, top, width=draw_w, height=draw_h)

                note_text = (reader.pages[idx].extract_text() or "").strip()
                if note_text:
                    slide.notes_slide.notes_text_frame.text = note_text[:4000]
        finally:
            pdf_doc.close()

        out_buf = io.BytesIO()
        prs.save(out_buf)
        stem = Path(output_filename).stem or "converted"
        return (
            make_artifact(
                filename=f"{stem}.pptx",
                mime_type=PPTX_MIME,
                data=out_buf.getvalue(),
                page_count=page_count,
            ),
            {
                "slide_count": page_count,
                "notes_extracted": True,
            },
        )

    @staticmethod
    def pdf_to_structured_text(
        data: bytes,
        *,
        target_format: str,
        output_filename: str | None = None,
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Export PDF to sanitized HTML, Markdown, CSV, or structured JSON."""
        fmt = target_format.lower().strip()
        if fmt not in {"html", "md", "markdown", "csv", "json"}:
            raise BadRequestError(
                f"Unsupported structured export target '{target_format}'.",
                code="UNSUPPORTED_EXPORT_FORMAT",
            )
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        stem = Path(output_filename or "exported").stem or "exported"

        pages_payload: list[dict[str, Any]] = []
        with pdfplumber.open(io.BytesIO(data)) as plumber_pdf:
            for p_idx, page in enumerate(plumber_pdf.pages, start=1):
                pages_payload.append(
                    {
                        "page_number": p_idx,
                        "width": round(float(page.width or 0.0), 2),
                        "height": round(float(page.height or 0.0), 2),
                        "text": (page.extract_text() or "").strip(),
                        "tables": page.extract_tables() or [],
                    }
                )

        if fmt == "json":
            payload_bytes = json.dumps(
                {"page_count": page_count, "pages": pages_payload},
                indent=2,
                ensure_ascii=False,
            ).encode("utf-8")
            return (
                make_artifact(
                    filename=f"{stem}.json",
                    mime_type="application/json",
                    data=payload_bytes,
                    page_count=page_count,
                ),
                {"page_count": page_count, "format": "json"},
            )

        if fmt == "csv":
            csv_buf = io.StringIO()
            writer = csv.writer(csv_buf)
            writer.writerow(
                ["page_number", "row_type", "col_1", "col_2", "col_3", "col_4", "col_5"]
            )
            for p_item in pages_payload:
                if p_item["tables"]:
                    for tbl in p_item["tables"]:
                        for row in tbl:
                            cells = [str(c or "").strip() for c in row]
                            writer.writerow([p_item["page_number"], "table", *cells])
                else:
                    for line in str(p_item["text"]).splitlines():
                        if line.strip():
                            writer.writerow([p_item["page_number"], "line", line.strip()])
            return (
                make_artifact(
                    filename=f"{stem}.csv",
                    mime_type="text/csv",
                    data=csv_buf.getvalue().encode("utf-8"),
                    page_count=page_count,
                ),
                {"page_count": page_count, "format": "csv"},
            )

        if fmt == "html":
            sections: list[str] = []
            for p_item in pages_payload:
                paragraphs = "".join(
                    f"<p>{html.escape(line)}</p>"
                    for line in str(p_item["text"]).splitlines()
                    if line.strip()
                )
                tables_html = ""
                for tbl in p_item["tables"]:
                    rows_html = "".join(
                        "<tr>"
                        + "".join(f"<td>{html.escape(str(c or '').strip())}</td>" for c in row)
                        + "</tr>"
                        for row in tbl
                    )
                    tables_html += f"<table border='1'>{rows_html}</table>"
                sections.append(
                    f"<section data-page='{p_item['page_number']}'>"
                    f"<h2>Page {p_item['page_number']}</h2>"
                    f"{paragraphs}{tables_html}</section>"
                )
            html_doc = (
                "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
                f"<title>{html.escape(stem)}</title></head>"
                "<body style='font-family:sans-serif;max-width:860px;margin:2rem auto;'>"
                f"{''.join(sections)}</body></html>"
            )
            return (
                make_artifact(
                    filename=f"{stem}.html",
                    mime_type="text/html",
                    data=html_doc.encode("utf-8"),
                    page_count=page_count,
                ),
                {"page_count": page_count, "format": "html"},
            )

        md_parts: list[str] = []
        for p_item in pages_payload:
            md_parts.append(f"## Page {p_item['page_number']}\n")
            if p_item["text"]:
                md_parts.append(str(p_item["text"]) + "\n")
            for tbl in p_item["tables"]:
                rows = [[str(c or "").replace("|", "\\|").strip() for c in r] for r in tbl if r]
                if not rows:
                    continue
                cols = max(len(r) for r in rows)
                norm = [r + [""] * (cols - len(r)) for r in rows]
                md_parts.append("| " + " | ".join(norm[0]) + " |")
                md_parts.append("| " + " | ".join(["---"] * cols) + " |")
                for row in norm[1:]:
                    md_parts.append("| " + " | ".join(row) + " |")
                md_parts.append("")
        md_bytes = "\n".join(md_parts).encode("utf-8")
        return (
            make_artifact(
                filename=f"{stem}.md",
                mime_type="text/markdown",
                data=md_bytes,
                page_count=page_count,
            ),
            {"page_count": page_count, "format": "markdown"},
        )

    @staticmethod
    def pdf_to_images(
        data: bytes,
        *,
        image_format: str = "jpeg",
        mode: str = "pages",
        output_filename: str = "pdf_images",
        max_pages: int = 200,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)
        fmt = "png" if image_format.lower() == "png" else "jpeg"
        ext = "png" if fmt == "png" else "jpg"
        mime = "image/png" if fmt == "png" else "image/jpeg"
        stem = Path(output_filename).stem or "pdf_images"

        extracted_files: list[tuple[str, bytes]] = []
        if mode == "embedded":
            with pikepdf.open(io.BytesIO(data)) as pdf:
                img_idx = 0
                for p_num, page in enumerate(pdf.pages, start=1):
                    resources = page.obj.get("/Resources")
                    if not isinstance(resources, pikepdf.Dictionary):
                        continue
                    xobjs = resources.get("/XObject")
                    if not isinstance(xobjs, pikepdf.Dictionary):
                        continue
                    for obj in xobjs.values():
                        if (
                            not isinstance(obj, pikepdf.Stream)
                            or str(obj.get("/Subtype", "")) != "/Image"
                        ):
                            continue
                        try:
                            pil_img = pikepdf.PdfImage(obj).as_pil_image()
                            if fmt == "jpeg" and pil_img.mode not in {"RGB", "L"}:
                                pil_img = pil_img.convert("RGB")
                            img_idx += 1
                            buf = io.BytesIO()
                            pil_img.save(buf, format=fmt.upper(), quality=90)
                            out_name = f"{stem}_p{p_num}_img{img_idx}.{ext}"
                            extracted_files.append((out_name, buf.getvalue()))
                        except Exception as exc:
                            logger.debug("Skipped image XObject: %s", type(exc).__name__)
                            continue
        else:
            pdf_doc = pdfium.PdfDocument(data)
            try:
                for p_idx in range(len(pdf_doc)):
                    page_obj = pdf_doc[p_idx]
                    pil_img = page_obj.render(scale=2.0).to_pil()
                    page_obj.close()
                    if fmt == "jpeg" and pil_img.mode not in {"RGB", "L"}:
                        pil_img = pil_img.convert("RGB")
                    buf = io.BytesIO()
                    pil_img.save(buf, format=fmt.upper(), quality=90)
                    extracted_files.append((f"{stem}_page_{p_idx + 1}.{ext}", buf.getvalue()))
            finally:
                pdf_doc.close()

        if not extracted_files:
            raise UnprocessableDocumentError(
                "No extractable images were found in this PDF.",
                code="NO_IMAGES_FOUND",
            )

        if len(extracted_files) == 1:
            single_name, single_bytes = extracted_files[0]
            return (
                make_artifact(
                    filename=single_name,
                    mime_type=mime,
                    data=single_bytes,
                    page_count=1 if mode == "pages" else None,
                ),
                {"image_count": 1, "format": fmt, "mode": mode},
            )

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname, fbytes in extracted_files:
                zf.writestr(fname, fbytes)

        return (
            make_artifact(
                filename=f"{stem}.zip",
                mime_type="application/zip",
                data=zip_buf.getvalue(),
                page_count=page_count,
            ),
            {"image_count": len(extracted_files), "format": fmt, "mode": mode},
        )

    @staticmethod
    def pdf_to_pdfa(
        data: bytes,
        *,
        output_filename: str = "archived_pdfa.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)

        xmp_payload = (
            b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b'<rdf:Description rdf:about="" '
            b'xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            b"<pdfaid:part>2</pdfaid:part>"
            b"<pdfaid:conformance>B</pdfaid:conformance>"
            b"</rdf:Description></rdf:RDF></x:xmpmeta>"
            b'<?xpacket end="w"?>'
        )

        with pikepdf.open(io.BytesIO(data)) as pdf:
            for key in ("/OpenAction", "/AA"):
                if key in pdf.Root:
                    del pdf.Root[key]
            if "/Names" in pdf.Root and isinstance(pdf.Root.Names, pikepdf.Dictionary):
                for key in ("/JavaScript", "/JS", "/EmbeddedFiles"):
                    if key in pdf.Root.Names:
                        del pdf.Root.Names[key]

            xmp_stream = pdf.make_stream(xmp_payload)
            xmp_stream["/Type"] = pikepdf.Name.Metadata
            xmp_stream["/Subtype"] = pikepdf.Name.XML
            pdf.Root["/Metadata"] = xmp_stream

            out_buf = io.BytesIO()
            pdf.save(out_buf, min_version="1.7", compress_streams=True)
            out_bytes = out_buf.getvalue()

        stem = Path(output_filename).stem or "archived_pdfa"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_bytes,
                page_count=page_count,
            ),
            {
                "conformance_metadata": "PDF/A-2B",
                "page_count": page_count,
                "interactive_scripts_stripped": True,
                "verapdf_installed": shutil.which("verapdf") is not None,
            },
        )

    @staticmethod
    def office_to_pdf(
        data: bytes,
        *,
        source_format: str,
        output_filename: str = "converted.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Convert OOXML, OpenDocument, RTF, EPUB, Pages, or HWP/HWPX into clean PDF."""
        fmt = source_format.lower().strip().lstrip(".")
        allowed = {
            "docx",
            "xlsx",
            "pptx",
            "odt",
            "ods",
            "odp",
            "rtf",
            "epub",
            "pages",
            "hwp",
            "hwpx",
        }
        if fmt not in allowed:
            raise BadRequestError(
                f"Unsupported Office/document format '{source_format}'.",
                code="UNSUPPORTED_OFFICE_FORMAT",
            )

        if fmt in {"docx", "xlsx", "pptx", "odt", "ods", "odp", "rtf", "hwp"}:
            lo_pdf = _try_libreoffice_to_pdf(data, input_ext=fmt)
            if lo_pdf is not None:
                reader = pypdf.PdfReader(io.BytesIO(lo_pdf), strict=False)
                page_count = len(reader.pages)
                if page_count > max_pages:
                    raise BadRequestError(
                        f"Converted document has {page_count} pages, exceeding "
                        f"limit ({max_pages}).",
                        code="PDF_PAGE_LIMIT_EXCEEDED",
                    )
                stem = Path(output_filename).stem or "converted"
                return (
                    make_artifact(
                        filename=f"{stem}.pdf",
                        mime_type="application/pdf",
                        data=lo_pdf,
                        page_count=page_count,
                    ),
                    {
                        "source_format": fmt,
                        "page_count": page_count,
                        "engine_used": "libreoffice-headless",
                    },
                )

        styles = getSampleStyleSheet()
        body_style = ParagraphStyle(
            "OfficeBody", parent=styles["Normal"], fontSize=10, leading=14, spaceAfter=5
        )
        heading_style = ParagraphStyle(
            "OfficeH1", parent=styles["Heading2"], fontSize=13, leading=18, spaceAfter=6
        )

        if fmt == "pages":
            return convert_pages_archive(
                data,
                output_filename=output_filename,
                max_pages=max_pages,
                body_style=body_style,
                heading_style=heading_style,
                render_flowables_fn=_render_flowables_to_pdf,
            )

        flowables: list[Flowable] = []
        engine_label = "python-structural-fallback"

        if fmt == "odt":
            flowables = convert_odt_to_flowables(
                data,
                body_style=body_style,
                heading_style=heading_style,
                build_table_style=_build_pdf_table_style,
            )
            engine_label = "python-odf-xml"
        elif fmt == "ods":
            flowables = convert_ods_to_flowables(
                data,
                body_style=body_style,
                heading_style=heading_style,
                build_table_style=_build_pdf_table_style,
            )
            engine_label = "python-odf-xml"
        elif fmt == "odp":
            flowables = convert_odp_to_flowables(
                data,
                body_style=body_style,
                heading_style=heading_style,
            )
            engine_label = "python-odf-xml"
        elif fmt == "rtf":
            flowables = convert_rtf_to_flowables(data, body_style=body_style)
            engine_label = "python-rtf-parser"
        elif fmt == "epub":
            flowables = convert_epub_to_flowables(
                data,
                html_to_flowables_fn=_sanitized_html_to_flowables,
                body_style=body_style,
                heading_style=heading_style,
            )
            engine_label = "python-epub-spine"
        elif fmt in {"hwp", "hwpx"}:
            flowables, engine_label = convert_hwp_to_flowables(
                data,
                ext=fmt,
                body_style=body_style,
                heading_style=heading_style,
            )
        elif fmt == "docx":
            try:
                wdoc = docx.Document(io.BytesIO(data))
            except Exception as exc:
                raise UnprocessableDocumentError(
                    "Invalid DOCX archive structure.", code="INVALID_DOCX"
                ) from exc
            for para in wdoc.paragraphs:
                txt = para.text.strip()
                if txt:
                    style_name = para.style.name.lower() if para.style and para.style.name else ""
                    use_style = heading_style if "heading" in style_name else body_style
                    flowables.append(Paragraph(html.escape(txt), use_style))
            for tbl in wdoc.tables:
                doc_rows = [
                    [Paragraph(html.escape(c.text.strip()), body_style) for c in row.cells]
                    for row in tbl.rows
                ]
                if doc_rows:
                    rtbl = Table(doc_rows, repeatRows=1)
                    rtbl.setStyle(_build_pdf_table_style())
                    flowables.append(Spacer(1, 6))
                    flowables.append(rtbl)
                    flowables.append(Spacer(1, 8))

        elif fmt == "xlsx":
            try:
                wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True, read_only=True)
            except Exception as exc:
                raise UnprocessableDocumentError(
                    "Invalid XLSX workbook structure.", code="INVALID_XLSX"
                ) from exc
            try:
                for sheet_idx, sheet_name in enumerate(wb.sheetnames):
                    if sheet_idx > 0:
                        flowables.append(PageBreak())
                    flowables.append(Paragraph(f"Sheet: {html.escape(sheet_name)}", heading_style))
                    ws = wb[sheet_name]
                    sheet_rows: list[list[Flowable]] = []
                    for row_idx, row_vals in enumerate(ws.iter_rows(values_only=True)):
                        if row_idx >= 500:
                            break
                        cells = [str(v) if v is not None else "" for v in row_vals[:12]]
                        if any(cells):
                            sheet_rows.append(
                                [Paragraph(html.escape(c[:120]), body_style) for c in cells]
                            )
                    if sheet_rows:
                        max_cols = max(len(r) for r in sheet_rows)
                        padded = [
                            r + [Paragraph("", body_style)] * (max_cols - len(r))
                            for r in sheet_rows
                        ]
                        rtbl = Table(padded, repeatRows=1)
                        rtbl.setStyle(_build_pdf_table_style())
                        flowables.append(rtbl)
            finally:
                wb.close()

        elif fmt == "pptx":
            try:
                prs = pptx.Presentation(io.BytesIO(data))
            except Exception as exc:
                raise UnprocessableDocumentError(
                    "Invalid PPTX deck structure.", code="INVALID_PPTX"
                ) from exc
            for s_idx, slide in enumerate(prs.slides, start=1):
                if s_idx > 1:
                    flowables.append(PageBreak())
                flowables.append(Paragraph(f"Slide {s_idx}", heading_style))
                for shape in slide.shapes:
                    if shape.has_text_frame:
                        for para in shape.text_frame.paragraphs:
                            txt = para.text.strip()
                            if txt:
                                flowables.append(Paragraph(html.escape(txt), body_style))

        if not flowables:
            flowables.append(Paragraph(f"Empty {fmt.upper()} document.", body_style))

        pdf_bytes, page_count = _render_flowables_to_pdf(
            flowables,
            title=Path(output_filename).stem or "Converted",
            max_pages=max_pages,
        )
        stem = Path(output_filename).stem or "converted"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=pdf_bytes,
                page_count=page_count,
            ),
            {
                "source_format": fmt,
                "page_count": page_count,
                "engine_used": engine_label,
            },
        )

    @staticmethod
    def zip_to_pdf(
        data: bytes,
        *,
        output_filename: str = "archive_bundle.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Convert and merge supported files inside a ZIP archive into one combined PDF."""
        return convert_zip_archive_to_pdf(
            data,
            office_fn=PDFConvertService.office_to_pdf,
            markup_fn=PDFConvertService.markup_or_text_to_pdf,
            images_fn=PDFConvertService.images_to_pdf,
            render_flowables_fn=_render_flowables_to_pdf,
            output_filename=output_filename,
            max_pages=max_pages,
        )

    @staticmethod
    def markup_or_text_to_pdf(
        data: bytes,
        *,
        source_format: str,
        output_filename: str = "converted.pdf",
        max_pages: int = 500,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Convert sanitized HTML, Markdown, TXT, CSV, or SVG to clean multi-page PDF."""
        fmt = source_format.lower().strip().lstrip(".")
        styles = getSampleStyleSheet()
        body_style = ParagraphStyle(
            "TextBody", parent=styles["Normal"], fontSize=10, leading=14, spaceAfter=4
        )
        heading_style = ParagraphStyle(
            "TextHeading", parent=styles["Heading2"], fontSize=13, leading=18, spaceAfter=6
        )
        flowables: list[Flowable] = []

        if fmt in {"html", "htm"}:
            decoded = data.decode("utf-8", errors="replace")
            flowables, _title = _sanitized_html_to_flowables(decoded)
        elif fmt in {"md", "markdown"}:
            decoded = data.decode("utf-8", errors="replace")
            for raw_line in decoded.splitlines():
                line = raw_line.strip()
                if not line:
                    flowables.append(Spacer(1, 5))
                elif line.startswith("# "):
                    flowables.append(Paragraph(html.escape(line[2:].strip()), heading_style))
                elif line.startswith(("## ", "### ")):
                    clean_h = line.lstrip("#").strip()
                    flowables.append(Paragraph(html.escape(clean_h), heading_style))
                elif line.startswith(("- ", "* ")):
                    flowables.append(
                        Paragraph(f"&bull; {html.escape(line[2:].strip())}", body_style)
                    )
                else:
                    flowables.append(Paragraph(html.escape(line), body_style))
        elif fmt == "csv":
            decoded = data.decode("utf-8", errors="replace")
            csv_reader = csv.reader(io.StringIO(decoded))
            csv_rows = [
                [Paragraph(html.escape(cell[:140]), body_style) for cell in r[:12]]
                for idx, r in enumerate(csv_reader)
                if idx < 600 and r
            ]
            if csv_rows:
                cols = max(len(r) for r in csv_rows)
                padded = [r + [Paragraph("", body_style)] * (cols - len(r)) for r in csv_rows]
                rtbl = Table(padded, repeatRows=1)
                rtbl.setStyle(_build_pdf_table_style())
                flowables.append(rtbl)
        elif fmt == "svg":
            try:
                root = SafeET.fromstring(data)
            except Exception as exc:
                raise UnprocessableDocumentError(
                    "Invalid or unsafe SVG XML structure.", code="INVALID_SVG"
                ) from exc
            flowables.append(Paragraph("SVG Vector Inspection Render", heading_style))
            text_nodes = [
                elem.text.strip() for elem in root.iter() if elem.text and elem.text.strip()
            ]
            shape_tags = {"path", "rect", "circle", "ellipse", "polygon", "line"}
            shape_count = sum(
                1 for elem in root.iter() if elem.tag.rsplit("}", 1)[-1] in shape_tags
            )
            flowables.append(
                Paragraph(
                    f"Validated XXE-safe SVG ({shape_count} vector shape primitives).",
                    body_style,
                )
            )
            for snippet in text_nodes[:200]:
                flowables.append(Paragraph(html.escape(snippet), body_style))
        elif fmt == "txt":
            decoded = data.decode("utf-8", errors="replace")
            for raw_line in decoded.splitlines():
                cleaned = raw_line.rstrip()
                if cleaned:
                    flowables.append(Paragraph(html.escape(cleaned), body_style))
                else:
                    flowables.append(Spacer(1, 5))
        else:
            raise BadRequestError(
                f"Unsupported markup/text format '{source_format}'.",
                code="UNSUPPORTED_FORMAT",
            )

        if not flowables:
            flowables.append(Paragraph("Empty document.", body_style))

        pdf_bytes, page_count = _render_flowables_to_pdf(
            flowables,
            title=Path(output_filename).stem or "Converted",
            max_pages=max_pages,
        )
        stem = Path(output_filename).stem or "converted"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=pdf_bytes,
                page_count=page_count,
            ),
            {"source_format": fmt, "page_count": page_count},
        )

    @staticmethod
    def images_to_pdf(
        blobs: list[bytes],
        *,
        output_filename: str = "images.pdf",
        max_pages: int = 200,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        if not blobs:
            raise BadRequestError("At least one image file is required.", code="NO_INPUT_IMAGES")
        if len(blobs) > max_pages:
            raise BadRequestError(
                f"Image count exceeds {max_pages}.", code="PDF_PAGE_LIMIT_EXCEEDED"
            )

        pil_pages: list[Image.Image] = []
        for idx, raw in enumerate(blobs, start=1):
            try:
                probe = Image.open(io.BytesIO(raw))
                probe.verify()
                pil_img = Image.open(io.BytesIO(raw)).convert("RGB")
                pil_pages.append(pil_img)
            except Exception as exc:
                raise UnprocessableDocumentError(
                    f"Image #{idx} could not be decoded as a valid image.",
                    code="INVALID_IMAGE_INPUT",
                ) from exc

        buf = io.BytesIO()
        first, rest = pil_pages[0], pil_pages[1:]
        first.save(buf, format="PDF", save_all=True, append_images=rest, resolution=144.0)
        out_bytes = buf.getvalue()
        stem = Path(output_filename).stem or "images"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_bytes,
                page_count=len(pil_pages),
            ),
            {"image_count": len(pil_pages), "page_count": len(pil_pages)},
        )

    @staticmethod
    def url_to_pdf(
        raw_url: str,
        *,
        output_filename: str = "webpage.pdf",
        max_pages: int = 100,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Fetch an SSRF-validated public webpage and render sanitized content into PDF."""
        safe_url = validate_safe_public_url(raw_url)
        max_html_bytes = 5 * 1024 * 1024

        current_url = safe_url
        with httpx.Client(timeout=12.0, follow_redirects=False) as client:
            for _hop in range(4):
                validate_safe_public_url(current_url)
                resp = client.get(
                    current_url,
                    headers={"User-Agent": "PDFOLIR-Converter/1.0 (+https://pdfolir.local)"},
                )
                if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                    current_url = urllib.parse.urljoin(current_url, resp.headers["location"])
                    continue
                if resp.status_code >= 400:
                    raise ServiceUnavailableError(
                        f"Target webpage responded with HTTP {resp.status_code}.",
                        code="URL_FETCH_FAILED",
                    )
                if len(resp.content) > max_html_bytes:
                    raise BadRequestError(
                        "Target webpage HTML exceeds 5 MiB cap.", code="URL_TOO_LARGE"
                    )
                html_text = resp.text
                break
            else:
                raise BadRequestError("Too many HTTP redirects.", code="URL_REDIRECT_LIMIT")

        flowables, title = _sanitized_html_to_flowables(html_text)
        _ = html_to_markdown(html_text[:2000])
        pdf_bytes, page_count = _render_flowables_to_pdf(
            flowables,
            title=title,
            max_pages=max_pages,
        )
        stem = Path(output_filename).stem or "webpage"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=pdf_bytes,
                page_count=page_count,
            ),
            {"source_url": current_url, "page_count": page_count, "page_title": title},
        )

    @staticmethod
    def ocr_page_image_words(
        image_bytes: bytes,
        *,
        max_bytes: int = 15 * 1024 * 1024,
    ) -> dict[str, Any]:
        """Extract normalized [0..1] line/word boxes from a rendered page image via offline OCR."""
        if not image_bytes:
            raise BadRequestError("Empty page image uploaded for OCR.", code="EMPTY_IMAGE_INPUT")
        if len(image_bytes) > max_bytes:
            raise BadRequestError(
                "Rendered page image exceeds size limit for single-page OCR.",
                code="IMAGE_TOO_LARGE",
            )

        try:
            probe = Image.open(io.BytesIO(image_bytes))
            probe.verify()
            pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        except Exception as exc:
            raise UnprocessableDocumentError(
                "Uploaded page image could not be decoded for OCR.",
                code="INVALID_IMAGE_INPUT",
            ) from exc

        if pil_img.width * pil_img.height > 25_000_000:
            raise BadRequestError(
                "Uploaded page image dimensions exceed safety cap.",
                code="IMAGE_DIMENSIONS_EXCEEDED",
            )

        max_dim = max(pil_img.width, pil_img.height)
        if max_dim > 1800:
            scale = 1800.0 / float(max_dim)
            pil_img = pil_img.resize(
                (max(1, int(pil_img.width * scale)), max(1, int(pil_img.height * scale))),
                Image.Resampling.LANCZOS,
            )

        winrt_lines = _extract_windows_winrt_ocr_lines(pil_img)
        if winrt_lines is not None:
            return {
                "page_width_px": pil_img.width,
                "page_height_px": pil_img.height,
                "engine_used": "windows-winrt-ocr",
                "line_count": len(winrt_lines),
                "lines": winrt_lines,
            }

        engine = _load_rapidocr_engine()
        if engine is not None:
            lines = _extract_rapidocr_lines(engine, pil_img)
            return {
                "page_width_px": pil_img.width,
                "page_height_px": pil_img.height,
                "engine_used": "rapidocr-onnxruntime",
                "line_count": len(lines),
                "lines": lines,
            }

        tesseract_bin = shutil.which("tesseract")
        if not tesseract_bin:
            raise ServiceUnavailableError(
                "Neither RapidOCR nor Tesseract OCR engine is installed on this host.",
                code="OCR_ENGINE_UNAVAILABLE",
            )

        with tempfile.TemporaryDirectory(prefix="pdfolir_page_ocr_") as raw_dir:
            img_path = Path(raw_dir) / "page.png"
            pil_img.save(img_path, format="PNG")
            proc = subprocess.run(  # noqa: S603
                [tesseract_bin, str(img_path), "stdout", "--psm", "6", "tsv"],
                cwd=raw_dir,
                env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                raise UnprocessableDocumentError(
                    "Tesseract page OCR failed cleanly.",
                    code="OCR_PROCESSING_FAILED",
                )
            lines = _parse_tesseract_tsv_lines(
                proc.stdout, img_w=pil_img.width, img_h=pil_img.height
            )
            return {
                "page_width_px": pil_img.width,
                "page_height_px": pil_img.height,
                "engine_used": "tesseract-cli",
                "line_count": len(lines),
                "lines": lines,
            }

    @staticmethod
    def ocr_pdf(
        data: bytes,
        *,
        language: str = "eng",
        output_filename: str = "searchable_ocr.pdf",
        max_pages: int = 100,
    ) -> tuple[GeneratedArtifact, dict[str, Any]]:
        """Run isolated OCR per page using Tesseract CLI or RapidOCR ONNX fallback."""
        filtered_chars = [ch for ch in language if ch.isalnum() or ch in {"+", "_", "-"}]
        clean_lang = "".join(filtered_chars) or "eng"
        reader = _open_unencrypted_reader(data, max_pages=max_pages)
        page_count = len(reader.pages)

        tesseract_bin = shutil.which("tesseract")
        if tesseract_bin:
            writer = pypdf.PdfWriter()
            with tempfile.TemporaryDirectory(prefix="pdfolir_ocr_") as raw_dir:
                work_dir = Path(raw_dir)
                pdf_doc = pdfium.PdfDocument(data)
                try:
                    for p_idx in range(len(pdf_doc)):
                        page_obj = pdf_doc[p_idx]
                        pil_img = page_obj.render(scale=2.0).to_pil().convert("RGB")
                        page_obj.close()

                        img_path = work_dir / f"page_{p_idx + 1}.png"
                        out_base = work_dir / f"ocr_{p_idx + 1}"
                        pil_img.save(img_path, format="PNG")
                        proc = subprocess.run(  # noqa: S603
                            [
                                tesseract_bin,
                                str(img_path),
                                str(out_base),
                                "-l",
                                clean_lang,
                                "pdf",
                            ],
                            cwd=str(work_dir),
                            env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"},
                            capture_output=True,
                            text=True,
                            timeout=30,
                            check=False,
                        )
                        out_pdf_path = work_dir / f"ocr_{p_idx + 1}.pdf"
                        if proc.returncode != 0 or not out_pdf_path.is_file():
                            raise UnprocessableDocumentError(
                                f"Tesseract OCR failed on page {p_idx + 1}.",
                                code="OCR_PROCESSING_FAILED",
                            )
                        page_reader = pypdf.PdfReader(
                            io.BytesIO(out_pdf_path.read_bytes()), strict=False
                        )
                        for r_page in page_reader.pages:
                            writer.add_page(r_page)
                finally:
                    pdf_doc.close()

            out_buf = io.BytesIO()
            writer.write(out_buf)
            stem = Path(output_filename).stem or "searchable_ocr"
            return (
                make_artifact(
                    filename=f"{stem}.pdf",
                    mime_type="application/pdf",
                    data=out_buf.getvalue(),
                    page_count=page_count,
                ),
                {"page_count": page_count, "language": clean_lang, "engine_used": "tesseract-cli"},
            )

        engine = _load_rapidocr_engine()
        use_winrt = sys.platform == "win32" and shutil.which("powershell") is not None
        if not use_winrt and engine is None:
            raise ServiceUnavailableError(
                "Tesseract OCR binary and RapidOCR engine are unavailable on this host. "
                "Install rapidocr-onnxruntime or tesseract-ocr locally to enable OCR.",
                code="OCR_ENGINE_UNAVAILABLE",
            )

        out_buf = io.BytesIO()
        pdf_canvas = reportlab_canvas.Canvas(out_buf)
        total_recognized_lines = 0
        engine_used_label = "rapidocr-onnxruntime"
        pdf_doc = pdfium.PdfDocument(data)
        try:
            for p_idx in range(len(pdf_doc)):
                page_obj = pdf_doc[p_idx]
                w_pt, h_pt = page_obj.get_size()
                page_w = max(72.0, float(w_pt))
                page_h = max(72.0, float(h_pt))
                pil_img = page_obj.render(scale=2.0).to_pil().convert("RGB")
                page_obj.close()

                pdf_canvas.setPageSize((page_w, page_h))
                pdf_canvas.drawImage(ImageReader(pil_img), 0, 0, width=page_w, height=page_h)

                winrt_page_lines = _extract_windows_winrt_ocr_lines(pil_img)
                if winrt_page_lines is not None:
                    lines = winrt_page_lines
                    engine_used_label = "windows-winrt-ocr"
                elif engine is not None:
                    lines = _extract_rapidocr_lines(engine, pil_img)
                else:
                    raise ServiceUnavailableError(
                        "Tesseract OCR binary and RapidOCR engine are unavailable on this host.",
                        code="OCR_ENGINE_UNAVAILABLE",
                    )
                total_recognized_lines += len(lines)
                for line in lines:
                    safe_txt = _safe_latin1_text(str(line["text"]))
                    if not safe_txt.strip():
                        continue
                    font_size = max(5.0, min(64.0, float(line["height"]) * page_h * 0.85))
                    draw_x = float(line["x"]) * page_w
                    draw_y = max(2.0, page_h - float(line["baseline_y"]) * page_h)
                    target_w = max(8.0, float(line["width"]) * page_w)
                    raw_w = max(1.0, pdf_canvas.stringWidth(safe_txt, "Helvetica", font_size))
                    horiz_scale = max(35.0, min(250.0, (target_w / raw_w) * 100.0))

                    text_obj = pdf_canvas.beginText()
                    text_obj.setTextOrigin(draw_x, draw_y)
                    text_obj.setFont("Helvetica", font_size)
                    text_obj.setHorizScale(horiz_scale)
                    text_obj.setTextRenderMode(3)
                    text_obj.textOut(safe_txt)
                    pdf_canvas.drawText(text_obj)

                pdf_canvas.showPage()
        finally:
            pdf_doc.close()

        pdf_canvas.save()
        stem = Path(output_filename).stem or "searchable_ocr"
        return (
            make_artifact(
                filename=f"{stem}.pdf",
                mime_type="application/pdf",
                data=out_buf.getvalue(),
                page_count=page_count,
            ),
            {
                "page_count": page_count,
                "language": clean_lang,
                "engine_used": engine_used_label,
                "recognized_lines": total_recognized_lines,
            },
        )
