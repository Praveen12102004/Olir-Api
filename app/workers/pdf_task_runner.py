"""Isolated child-process PDF execution entrypoint (`python -m app.workers.pdf_task_runner`).

Intentionally imports only `app.core.exceptions` + `app.engines.pdf` so untrusted PDFs run
outside the FastAPI process with zero database credentials or cryptographic session secrets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Literal

from PIL import Image

from app.core.constants import DEFAULT_THUMBNAIL_WIDTH, PNG_MIME_TYPE
from app.core.exceptions import AppError
from app.engines.pdf.inspection import PDFInspectionService
from app.engines.pdf.operations import (
    GeneratedArtifact,
    PDFMergeService,
    PDFPageService,
    PDFSplitService,
)

# Cap decoded image surface to 45 MP (~180 MB RGBA) inside isolated workers to stop pixel bombs.
Image.MAX_IMAGE_PIXELS = 45_000_000


def _artifact_record(artifact: GeneratedArtifact, output_dir: Path, idx: int) -> dict[str, Any]:
    disk_name = f"out_{idx:03d}.bin"
    (output_dir / disk_name).write_bytes(artifact.data)
    return {
        "disk_name": disk_name,
        "filename": artifact.filename,
        "mime_type": artifact.mime_type,
        "page_count": artifact.page_count,
        "sha256_checksum": artifact.sha256_checksum,
    }


def _execute_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    started = time.perf_counter()
    operation = str(manifest["operation"])
    input_paths = [Path(p) for p in manifest["input_paths"]]
    output_dir = Path(manifest["output_dir"])
    params: dict[str, Any] = dict(manifest.get("parameters") or {})
    max_upload_bytes = int(manifest["max_upload_bytes"])
    max_pdf_pages = int(manifest["max_pdf_pages"])
    max_merge_files = int(manifest["max_merge_files"])

    inputs = [path.read_bytes() for path in input_paths]

    if operation == "inspect_pdf":
        inspection = PDFInspectionService.inspect_bytes(
            inputs[0],
            max_upload_bytes=max_upload_bytes,
            max_pdf_pages=max_pdf_pages,
        )
        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": inspection.to_dict(),
            "artifacts": [],
        }

    if operation == "render_thumbnail":
        from app.engines.pdf.rendering import PDFRenderingService

        page_number = int(params.get("page_number", 1))
        width = int(params.get("width", DEFAULT_THUMBNAIL_WIDTH))
        png_bytes = PDFRenderingService.render_page_png(
            inputs[0],
            page_number=page_number,
            target_width=width,
        )
        disk_name = f"thumb_p{page_number}.png"
        (output_dir / disk_name).write_bytes(png_bytes)
        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "artifacts": [
                {
                    "disk_name": disk_name,
                    "filename": disk_name,
                    "mime_type": PNG_MIME_TYPE,
                    "page_count": 1,
                    "sha256_checksum": hashlib.sha256(png_bytes).hexdigest(),
                }
            ],
        }

    artifacts: list[GeneratedArtifact] = []
    if operation == "delete_pages":
        artifacts.append(
            PDFPageService.delete_pages(
                inputs[0],
                pages_to_delete=[int(p) for p in params["pages_to_delete"]],
                output_filename=str(params.get("output_filename") or "edited.pdf"),
                max_pages=max_pdf_pages,
            )
        )
    elif operation == "reorder_pages":
        artifacts.append(
            PDFPageService.reorder_pages(
                inputs[0],
                page_order=[int(p) for p in params["page_order"]],
                output_filename=str(params.get("output_filename") or "reordered.pdf"),
                max_pages=max_pdf_pages,
            )
        )
    elif operation == "rotate_pages":
        raw_rotations = params.get("page_rotations") or {}
        parsed_rotations = {int(k): int(v) for k, v in raw_rotations.items()}
        rotate_all_raw = params.get("rotate_all_degrees")
        rotate_all = int(rotate_all_raw) if rotate_all_raw is not None else None
        artifacts.append(
            PDFPageService.rotate_pages(
                inputs[0],
                page_rotations=parsed_rotations or None,
                rotate_all_degrees=rotate_all,
                output_filename=str(params.get("output_filename") or "rotated.pdf"),
                max_pages=max_pdf_pages,
            )
        )
    elif operation == "extract_pages":
        artifacts.append(
            PDFPageService.extract_pages(
                inputs[0],
                pages=[int(p) for p in params["pages"]],
                output_filename=str(params.get("output_filename") or "extracted.pdf"),
                max_pages=max_pdf_pages,
            )
        )
    elif operation == "merge_pdfs":
        artifacts.append(
            PDFMergeService.merge_pdfs(
                inputs,
                output_filename=str(params.get("output_filename") or "merged.pdf"),
                max_files=max_merge_files,
                max_total_pages=max_pdf_pages,
            )
        )
    elif operation == "split_pdf":
        artifacts.extend(
            PDFSplitService.split_pdf(
                inputs[0],
                mode=str(params["mode"]),
                ranges=[str(r) for r in params["ranges"]] if params.get("ranges") else None,
                output_prefix=str(params.get("output_prefix") or "split"),
                include_zip=bool(params.get("include_zip", True)),
                max_pages=max_pdf_pages,
            )
        )
    elif operation == "protect_pdf":
        from app.engines.pdf.security_ops import PDFSecurityService

        art, meta = PDFSecurityService.protect_pdf(
            inputs[0],
            user_password=str(params["user_password"]),
            owner_password=str(params["owner_password"]) if params.get("owner_password") else None,
            allow_printing=bool(params.get("allow_printing", True)),
            allow_copying=bool(params.get("allow_copying", False)),
            output_filename=str(params.get("output_filename") or "protected.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "unlock_pdf":
        from app.engines.pdf.security_ops import PDFSecurityService

        art, meta = PDFSecurityService.unlock_pdf(
            inputs[0],
            password=str(params["password"]),
            output_filename=str(params.get("output_filename") or "unlocked.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "sanitize_pdf":
        from app.engines.pdf.security_ops import PDFSecurityService

        art, meta = PDFSecurityService.sanitize_pdf(
            inputs[0],
            strip_javascript=bool(params.get("strip_javascript", True)),
            strip_embedded_files=bool(params.get("strip_embedded_files", True)),
            strip_metadata=bool(params.get("strip_metadata", True)),
            output_filename=str(params.get("output_filename") or "sanitized.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "redact_pdf":
        from app.engines.pdf.security_ops import PDFSecurityService

        art, meta = PDFSecurityService.redact_pdf(
            inputs[0],
            terms=[str(t) for t in params.get("terms", [])],
            page_boxes=list(params.get("page_boxes", [])),
            wipe_metadata=bool(params.get("wipe_metadata", True)),
            output_filename=str(params.get("output_filename") or "redacted.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "compress_pdf":
        from app.engines.pdf.optimize_repair import PDFOptimizeService

        art, meta = PDFOptimizeService.compress_pdf(
            inputs[0],
            level=params.get("level", "balanced"),
            output_filename=str(params.get("output_filename") or "compressed.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "repair_pdf":
        from app.engines.pdf.optimize_repair import PDFOptimizeService

        art, meta = PDFOptimizeService.repair_pdf(
            inputs[0],
            output_filename=str(params.get("output_filename") or "repaired.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "pdf_to_docx":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.pdf_to_docx(
            inputs[0],
            output_filename=str(params.get("output_filename") or "converted.docx"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "pdf_to_xlsx":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.pdf_to_xlsx(
            inputs[0],
            output_filename=str(params.get("output_filename") or "converted.xlsx"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "pdf_to_pptx":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.pdf_to_pptx(
            inputs[0],
            output_filename=str(params.get("output_filename") or "converted.pptx"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "pdf_to_structured_text":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.pdf_to_structured_text(
            inputs[0],
            target_format=str(params.get("target_format") or "markdown"),
            output_filename=str(params.get("output_filename") or "exported"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "pdf_to_images":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.pdf_to_images(
            inputs[0],
            image_format=str(params.get("image_format") or "jpeg"),
            mode=str(params.get("mode") or "pages"),
            output_filename=str(params.get("output_filename") or "pdf_images"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "pdf_to_pdfa":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.pdf_to_pdfa(
            inputs[0],
            output_filename=str(params.get("output_filename") or "archived_pdfa.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "office_to_pdf":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.office_to_pdf(
            inputs[0],
            source_format=str(params.get("source_format") or "docx"),
            output_filename=str(params.get("output_filename") or "converted.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "markup_to_pdf":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.markup_or_text_to_pdf(
            inputs[0],
            source_format=str(params.get("source_format") or "html"),
            output_filename=str(params.get("output_filename") or "converted.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "zip_to_pdf":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.zip_to_pdf(
            inputs[0],
            output_filename=str(params.get("output_filename") or "archive_bundle.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "images_to_pdf":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.images_to_pdf(
            inputs,
            output_filename=str(params.get("output_filename") or "images.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "url_to_pdf":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.url_to_pdf(
            str(params["url"]),
            output_filename=str(params.get("output_filename") or "webpage.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "ocr_pdf":
        from app.engines.pdf.convert_ops import PDFConvertService

        art, meta = PDFConvertService.ocr_pdf(
            inputs[0],
            language=str(params.get("language") or "eng"),
            output_filename=str(params.get("output_filename") or "searchable_ocr.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "ocr_page_words":
        from app.engines.pdf.convert_ops import PDFConvertService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFConvertService.ocr_page_image_words(
                inputs[0],
                max_bytes=max_upload_bytes,
            ),
            "artifacts": [],
        }
    elif operation == "compare_pdfs":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        art, meta = PDFCompareAndQAService.compare_pdfs(
            inputs[0],
            inputs[1],
            output_filename=str(params.get("output_filename") or "comparison_report.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "inspect_pdf_health":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFCompareAndQAService.inspect_pdf_health(
                inputs[0],
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation == "extract_intelligence":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFCompareAndQAService.extract_intelligence(
                inputs[0],
                max_sentences=int(params.get("max_sentences") or 7),
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation == "inspect_forms":
        from app.engines.pdf.forms_and_sign import PDFFormsAndSignService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFFormsAndSignService.inspect_form_fields(
                inputs[0],
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation == "fill_forms":
        from app.engines.pdf.forms_and_sign import PDFFormsAndSignService

        art, meta = PDFFormsAndSignService.fill_form_fields(
            inputs[0],
            field_values=dict(params.get("field_values") or {}),
            output_filename=str(params.get("output_filename") or "filled_form.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "sign_pdf":
        from app.engines.pdf.forms_and_sign import PDFFormsAndSignService

        art, meta = PDFFormsAndSignService.sign_pdf_simple(
            inputs[0],
            signer_name=str(params["signer_name"]),
            signer_email=str(params["signer_email"]) if params.get("signer_email") else None,
            reason=str(params.get("reason") or "Document approval"),
            page_number=int(params["page_number"]) if params.get("page_number") else None,
            add_audit_page=bool(params.get("add_audit_page", True)),
            output_filename=str(params.get("output_filename") or "signed.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "inspect_pii":
        from app.engines.pdf.security_ops import PDFSecurityService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFSecurityService.inspect_pii_candidates(
                inputs[0],
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation == "auto_fix_health":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        art, meta = PDFCompareAndQAService.auto_fix_pdf_health(
            inputs[0],
            target_page_size=str(params.get("target_page_size") or "keep"),
            output_filename=str(params.get("output_filename") or "fixed_healthy.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "flatten_pdf":
        from app.engines.pdf.optimize_repair import PDFOptimizeService

        raw_mode = str(params.get("mode") or "visual")
        mode_val: Literal["visual", "forms"] = "forms" if raw_mode == "forms" else "visual"
        art, meta = PDFOptimizeService.flatten_pdf(
            inputs[0],
            mode=mode_val,
            dpi=int(params.get("dpi") or 150),
            output_filename=str(params.get("output_filename") or "flattened.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "fit_target_size":
        from app.engines.pdf.optimize_repair import PDFOptimizeService

        art, meta = PDFOptimizeService.fit_target_size_pdf(
            inputs[0],
            target_kb=int(params.get("target_kb") or 200),
            normalize_a4_portrait=bool(params.get("normalize_a4_portrait", False)),
            auto_rotate_landscape=bool(params.get("auto_rotate_landscape", False)),
            flatten_layers=bool(params.get("flatten_layers", False)),
            output_filename=str(params.get("output_filename") or "portal_fitted.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "smart_clean":
        from app.engines.pdf.optimize_repair import PDFOptimizeService

        raw_action = str(params.get("action") or "remove_blanks")
        clean_action: Literal["remove_blanks", "duplex_collate", "two_up_booklet"]
        if raw_action == "duplex_collate":
            clean_action = "duplex_collate"
        elif raw_action == "two_up_booklet":
            clean_action = "two_up_booklet"
        else:
            clean_action = "remove_blanks"
        art, meta = PDFOptimizeService.smart_clean_and_booklet(
            inputs,
            action=clean_action,
            reverse_backs=bool(params.get("reverse_backs", True)),
            output_filename=str(params.get("output_filename") or "smart_cleaned.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "safe_send_shield":
        from app.engines.pdf.security_ops import PDFSecurityService

        art, meta = PDFSecurityService.safe_send_shield(
            inputs[0],
            recipient_purpose=str(params.get("recipient_purpose") or "Authorized Recipient"),
            scrub_pii=bool(params.get("scrub_pii", True)),
            wipe_metadata=bool(params.get("wipe_metadata", True)),
            flatten=bool(params.get("flatten", True)),
            output_filename=str(params.get("output_filename") or "safe_shared.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    elif operation == "chat_with_pdf":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFCompareAndQAService.chat_with_pdf(
                inputs[0],
                question=str(params.get("question") or "Summarize the main topics"),
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation == "generate_questions":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFCompareAndQAService.generate_study_questions(
                inputs[0],
                max_questions=int(params.get("max_questions") or 8),
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation == "extract_translation_segments":
        from app.engines.pdf.compare_and_qa import PDFCompareAndQAService

        duration_ms = max(1, int((time.perf_counter() - started) * 1000))
        return {
            "status": "ok",
            "duration_ms": duration_ms,
            "inspection": PDFCompareAndQAService.extract_translatable_segments(
                inputs[0],
                target_language=str(params.get("target_language") or "es"),
                max_pages=max_pdf_pages,
            ),
            "artifacts": [],
        }
    elif operation in {"watermark_pdf", "page_numbers"}:
        from app.engines.pdf.forms_and_sign import PDFFormsAndSignService

        mode = "watermark" if operation == "watermark_pdf" else "page_numbers"
        art, meta = PDFFormsAndSignService.watermark_or_number_pdf(
            inputs[0],
            mode=mode,
            text_value=str(params.get("text_value") or "CONFIDENTIAL"),
            position=str(params.get("position") or "bottom-center"),
            output_filename=str(params.get("output_filename") or f"{mode}.pdf"),
            max_pages=max_pdf_pages,
        )
        artifacts.append(art)
        inspection_meta = meta
    else:
        return {
            "status": "error",
            "duration_ms": 1,
            "error_code": "UNSUPPORTED_WORKER_OPERATION",
            "error_message": f"Unsupported worker operation: {operation}",
            "error_status_code": 400,
            "retryable": False,
        }

    records = [
        _artifact_record(artifact, output_dir, idx)
        for idx, artifact in enumerate(artifacts, start=1)
    ]
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    return {
        "status": "ok",
        "duration_ms": duration_ms,
        "inspection": locals().get("inspection_meta"),
        "artifacts": records,
    }


def _apply_worker_os_limits() -> None:
    """Apply hard CPU/memory bounds inside Posix worker child processes."""
    if sys.platform == "win32":
        return
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (35, 45))
        mem_cap = 1536 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_cap, mem_cap))
    except (ImportError, OSError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
    _apply_worker_os_limits()
    parser = argparse.ArgumentParser(description="PDFOLIR isolated PDF worker process")
    parser.add_argument("--manifest", required=True, help="Path to validated JSON job manifest")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    result_path = Path(manifest["result_path"])

    try:
        payload = _execute_manifest(manifest)
    except AppError as exc:
        payload = {
            "status": "error",
            "duration_ms": 1,
            "error_code": exc.error_code,
            "error_message": exc.message,
            "error_status_code": exc.status_code,
            "retryable": False,
        }
    except Exception:
        payload = {
            "status": "error",
            "duration_ms": 1,
            "error_code": "WORKER_EXECUTION_FAILED",
            "error_message": "Document processing failed inside isolated worker.",
            "error_status_code": 422,
            "retryable": False,
        }

    result_path.write_text(json.dumps(payload), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
