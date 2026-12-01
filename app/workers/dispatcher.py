"""Worker dispatchers executing untrusted PDF jobs safely outside the main API process."""

import asyncio
import base64
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from app.core.exceptions import ConfigurationError, ServiceUnavailableError
from app.workers.contracts import WorkerArtifactPayload, WorkerTaskRequest, WorkerTaskResult

_BACKEND_ROOT = Path(__file__).resolve().parents[2]
_SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
)


def _build_scrubbed_worker_env(work_dir: Path) -> dict[str, str]:
    """Build child env inheriting only OS runtime vars, excluding DB URLs and HMAC secrets."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            env[key] = val
    env["PYTHONPATH"] = str(_BACKEND_ROOT)
    env["PYTHONUTF8"] = "1"
    env["TMPDIR"] = str(work_dir)
    env["TEMP"] = str(work_dir)
    env["TMP"] = str(work_dir)
    return env


class SubprocessWorkerDispatcher:
    """Isolates untrusted PDF tasks inside a bounded subprocess pool with timeouts."""

    def __init__(
        self,
        *,
        max_concurrent_workers: int = 6,
        queue_timeout_seconds: float = 3.0,
    ) -> None:
        self._semaphore = asyncio.Semaphore(max(1, int(max_concurrent_workers)))
        self._queue_timeout_seconds = max(0.2, float(queue_timeout_seconds))

    async def run_task(self, request: WorkerTaskRequest) -> WorkerTaskResult:
        if not request.input_blobs:
            raise ValueError("WorkerTaskRequest requires at least one input blob.")

        try:
            await asyncio.wait_for(
                self._semaphore.acquire(),
                timeout=self._queue_timeout_seconds,
            )
        except TimeoutError as exc:
            raise ServiceUnavailableError(
                "Document workers are temporarily at capacity under high traffic. "
                "Please retry in a few seconds.",
                code="PROCESSING_CAPACITY_BUSY",
            ) from exc

        try:
            return await self._execute_subprocess(request)
        finally:
            self._semaphore.release()

    async def _execute_subprocess(self, request: WorkerTaskRequest) -> WorkerTaskResult:

        with tempfile.TemporaryDirectory(prefix="pdfolir_wrk_") as raw_tmp:
            work_dir = Path(raw_tmp)
            input_dir = work_dir / "inputs"
            output_dir = work_dir / "outputs"
            input_dir.mkdir(parents=True, exist_ok=True)
            output_dir.mkdir(parents=True, exist_ok=True)

            input_paths: list[str] = []
            for idx, blob in enumerate(request.input_blobs, start=1):
                in_path = input_dir / f"in_{idx:03d}.pdf"
                in_path.write_bytes(blob)
                input_paths.append(str(in_path))

            manifest_path = work_dir / "manifest.json"
            result_path = work_dir / "result.json"
            manifest = {
                "operation": request.operation,
                "input_paths": input_paths,
                "output_dir": str(output_dir),
                "result_path": str(result_path),
                "parameters": request.parameters,
                "max_upload_bytes": request.max_upload_bytes,
                "max_pdf_pages": request.max_pdf_pages,
                "max_merge_files": request.max_merge_files,
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "app.workers.pdf_task_runner",
                "--manifest",
                str(manifest_path),
                cwd=str(_BACKEND_ROOT),
                env=_build_scrubbed_worker_env(work_dir),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                _stdout, _stderr = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=float(request.timeout_seconds),
                )
            except TimeoutError as exc:
                proc.kill()
                await proc.wait()
                raise ServiceUnavailableError(
                    "Document processing exceeded the safe time limit. "
                    "Try splitting large files first.",
                    code="PROCESSING_WORKER_TIMEOUT",
                ) from exc

            if not result_path.is_file():
                raise ServiceUnavailableError(
                    "Isolated worker exited before producing a verified result.",
                    code="PROCESSING_WORKER_CRASHED",
                )

            raw_result: dict[str, Any] = json.loads(result_path.read_text(encoding="utf-8"))
            if raw_result.get("status") != "ok":
                return WorkerTaskResult(
                    status="error",
                    duration_ms=int(raw_result.get("duration_ms", 1)),
                    error_code=str(raw_result.get("error_code") or "PROCESSING_FAILED"),
                    error_message=str(
                        raw_result.get("error_message") or "Document processing failed."
                    ),
                    error_status_code=int(raw_result.get("error_status_code", 422)),
                    retryable=bool(raw_result.get("retryable", False)),
                )

            loaded_artifacts: list[WorkerArtifactPayload] = []
            for item in raw_result.get("artifacts", []):
                disk_file = (output_dir / str(item["disk_name"])).resolve()
                if not disk_file.is_relative_to(output_dir.resolve()) or not disk_file.is_file():
                    raise ServiceUnavailableError(
                        "Worker output verification failed.",
                        code="PROCESSING_OUTPUT_MISSING",
                    )
                loaded_artifacts.append(
                    WorkerArtifactPayload(
                        filename=str(item["filename"]),
                        mime_type=str(item["mime_type"]),
                        data=disk_file.read_bytes(),
                        page_count=(
                            int(item["page_count"]) if item.get("page_count") is not None else None
                        ),
                        sha256_checksum=str(item["sha256_checksum"]),
                    )
                )

            return WorkerTaskResult(
                status="ok",
                duration_ms=int(raw_result.get("duration_ms", 1)),
                inspection=raw_result.get("inspection"),
                artifacts=loaded_artifacts,
            )


class CeleryWorkerDispatcher:
    """Warm distributed Redis/Celery worker dispatcher eliminating Python startup overhead."""

    def __init__(self, *, broker_url: str | None = None, always_eager: bool = False) -> None:
        self._broker_url = broker_url
        self._always_eager = always_eager

    async def run_task(self, request: WorkerTaskRequest) -> WorkerTaskResult:
        from app.workers.celery_app import celery_app, run_pdf_operation_task

        if not self._always_eager:
            effective_url = (self._broker_url or "").strip()
            if not effective_url:
                raise ConfigurationError(
                    "Celery worker mode requires REDIS_URL configuration; "
                    "use WORKER_MODE=subprocess locally."
                )
            celery_app.conf.broker_url = effective_url
            celery_app.conf.result_backend = effective_url

        inputs_b64 = [base64.b64encode(blob).decode("ascii") for blob in request.input_blobs]
        task_kwargs: dict[str, Any] = {
            "operation": request.operation,
            "inputs_b64": inputs_b64,
            "parameters": dict(request.parameters),
            "max_upload_bytes": int(request.max_upload_bytes),
            "max_pdf_pages": int(request.max_pdf_pages),
            "max_merge_files": int(request.max_merge_files),
        }

        def _dispatch_sync() -> dict[str, Any]:
            if self._always_eager:
                prev_eager = bool(celery_app.conf.task_always_eager)
                celery_app.conf.task_always_eager = True
                try:
                    res = run_pdf_operation_task.apply(kwargs=task_kwargs)
                    return dict(res.get(timeout=float(request.timeout_seconds)))
                finally:
                    celery_app.conf.task_always_eager = prev_eager
            async_res = run_pdf_operation_task.apply_async(
                kwargs=task_kwargs,
                queue="pdfolir_pdf",
            )
            return dict(async_res.get(timeout=float(request.timeout_seconds)))

        try:
            raw_result = await asyncio.to_thread(_dispatch_sync)
        except TimeoutError as exc:
            raise ServiceUnavailableError(
                "Warm Celery worker exceeded processing time limit.",
                code="PROCESSING_WORKER_TIMEOUT",
            ) from exc
        except Exception as exc:
            raise ServiceUnavailableError(
                "Warm Celery worker queue is temporarily unavailable.",
                code="PROCESSING_WORKER_UNAVAILABLE",
            ) from exc

        if raw_result.get("status") != "ok":
            return WorkerTaskResult(
                status="error",
                duration_ms=int(raw_result.get("duration_ms", 1)),
                error_code=str(raw_result.get("error_code") or "PROCESSING_FAILED"),
                error_message=str(raw_result.get("error_message") or "Document processing failed."),
                error_status_code=int(raw_result.get("error_status_code", 422)),
                retryable=bool(raw_result.get("retryable", False)),
            )

        loaded_artifacts = [
            WorkerArtifactPayload(
                filename=str(item["filename"]),
                mime_type=str(item["mime_type"]),
                data=base64.b64decode(str(item["data_b64"]).encode("ascii")),
                page_count=(
                    int(item["page_count"]) if item.get("page_count") is not None else None
                ),
                sha256_checksum=str(item["sha256_checksum"]),
            )
            for item in raw_result.get("artifacts", [])
        ]
        return WorkerTaskResult(
            status="ok",
            duration_ms=int(raw_result.get("duration_ms", 1)),
            inspection=raw_result.get("inspection"),
            artifacts=loaded_artifacts,
        )
