"""Warm Celery + Redis PDF worker keeping heavy PDF parsers/renderers preloaded in RAM.

Start worker with:
    celery -A app.workers.celery_app worker --loglevel=INFO --concurrency=2 -Q pdfolir_pdf
"""

from __future__ import annotations

import base64
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

from celery import Celery
from celery.signals import worker_process_init

from app.workers.pdf_task_runner import _apply_worker_os_limits, _execute_manifest

logger = logging.getLogger(__name__)


def _resolve_redis_url() -> str:
    env_url = os.environ.get("REDIS_URL", "").strip()
    if env_url:
        return env_url
    try:
        from app.core.config import get_settings

        return get_settings().redis_url
    except Exception:
        return "redis://127.0.0.1:6379/0"


_REDIS_URL = _resolve_redis_url()

celery_app = Celery(
    "pdfolir_worker",
    broker=_REDIS_URL,
    backend=_REDIS_URL,
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_default_queue="pdfolir_pdf",
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=45,
    task_time_limit=60,
    result_expires=300,
    broker_connection_retry_on_startup=True,
)


@worker_process_init.connect  # type: ignore[untyped-decorator]
def _warmup_worker_process(**_kwargs: Any) -> None:
    """Apply OS limits and pre-import heavy PDF engines once per forked worker process."""
    _apply_worker_os_limits()
    for module_name in ("pikepdf", "pypdf", "pdfplumber", "pypdfium2", "reportlab", "qrcode"):
        try:
            __import__(module_name)
        except Exception as exc:
            logger.debug("Optional engine preload skipped for %s: %s", module_name, exc)


@celery_app.task(name="pdfolir.run_pdf_operation")  # type: ignore[untyped-decorator]
def run_pdf_operation_task(
    *,
    operation: str,
    inputs_b64: list[str],
    parameters: dict[str, Any],
    max_upload_bytes: int,
    max_pdf_pages: int,
    max_merge_files: int,
) -> dict[str, Any]:
    """Execute one PDF worker job in a pre-warmed Celery worker with temp-dir cleanup."""
    with tempfile.TemporaryDirectory(prefix="pdfolir_celery_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        input_dir = tmp_path / "inputs"
        output_dir = tmp_path / "outputs"
        input_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)

        input_paths: list[str] = []
        for idx, b64_blob in enumerate(inputs_b64, start=1):
            in_file = input_dir / f"in_{idx:03d}.bin"
            in_file.write_bytes(base64.b64decode(b64_blob.encode("ascii")))
            input_paths.append(str(in_file))

        manifest = {
            "operation": operation,
            "input_paths": input_paths,
            "output_dir": str(output_dir),
            "result_path": str(tmp_path / "result.json"),
            "parameters": dict(parameters),
            "max_upload_bytes": int(max_upload_bytes),
            "max_pdf_pages": int(max_pdf_pages),
            "max_merge_files": int(max_merge_files),
        }
        raw_result = _execute_manifest(manifest)
        if raw_result.get("status") != "ok":
            return raw_result

        encoded_artifacts: list[dict[str, Any]] = []
        for item in raw_result.get("artifacts", []):
            out_file = (output_dir / str(item["disk_name"])).resolve()
            if not out_file.is_relative_to(output_dir.resolve()) or not out_file.is_file():
                return {
                    "status": "error",
                    "duration_ms": 1,
                    "error_code": "PROCESSING_OUTPUT_MISSING",
                    "error_message": "Celery worker output missing.",
                    "error_status_code": 503,
                    "retryable": False,
                }
            encoded_artifacts.append(
                {
                    "filename": str(item["filename"]),
                    "mime_type": str(item["mime_type"]),
                    "page_count": item.get("page_count"),
                    "sha256_checksum": str(item["sha256_checksum"]),
                    "data_b64": base64.b64encode(out_file.read_bytes()).decode("ascii"),
                }
            )

        return {
            "status": "ok",
            "duration_ms": int(raw_result.get("duration_ms", 1)),
            "inspection": raw_result.get("inspection"),
            "artifacts": encoded_artifacts,
        }
