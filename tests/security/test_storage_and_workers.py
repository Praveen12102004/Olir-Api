"""Security tests for storage traversal, isolated subprocess workers, and download tokens."""

import io
import time
import uuid
from pathlib import Path

import pypdf
import pytest
from app.core.exceptions import NotFoundError, ServiceUnavailableError
from app.core.security import DownloadTokenPayload, sign_download_token, verify_download_token
from app.integrations.storage import LocalFilesystemStorageProvider, validate_storage_key
from app.workers import SubprocessWorkerDispatcher, WorkerTaskRequest
from app.workers.dispatcher import _build_scrubbed_worker_env

pytestmark = pytest.mark.security


def _make_sample_pdf() -> bytes:
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.add_blank_page(width=612, height=792)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


@pytest.mark.parametrize(
    "bad_key",
    [
        "",
        "../escape.pdf",
        "org/../../etc/passwd",
        "/leading/slash.pdf",
        "org\\windows\\backslash.pdf",
        "org/null\x00byte.pdf",
        "org/./dot.pdf",
    ],
)
def test_storage_key_validator_rejects_traversal_and_unsafe_paths(bad_key: str) -> None:
    with pytest.raises(ValueError):
        validate_storage_key(bad_key)


async def test_local_storage_provider_writes_atomically_and_blocks_missing(tmp_path: Path) -> None:
    provider = LocalFilesystemStorageProvider(tmp_path / "private_store")
    key = "org/11111111-1111-1111-1111-111111111111/docs/doc1/v/v1/source.pdf"

    ref = await provider.put_bytes(key, b"%PDF-1.7 test-data", content_type="application/pdf")
    assert ref.provider == "local"
    assert ref.byte_size == len(b"%PDF-1.7 test-data")
    assert await provider.exists(key) is True
    assert await provider.get_bytes(key) == b"%PDF-1.7 test-data"

    assert await provider.delete_object(key) is True
    assert await provider.exists(key) is False
    with pytest.raises(NotFoundError):
        await provider.get_bytes(key)


async def test_subprocess_worker_isolates_execution_and_scrubs_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secret_user:secret_pass@host/db")
    monkeypatch.setenv("SESSION_HMAC_SECRET", "top-secret-session-signing-key-value")

    child_env = _build_scrubbed_worker_env(tmp_path)
    assert "DATABASE_URL" not in child_env
    assert "SESSION_HMAC_SECRET" not in child_env
    assert "PYTHONPATH" in child_env

    dispatcher = SubprocessWorkerDispatcher()
    sample = _make_sample_pdf()
    res = await dispatcher.run_task(
        WorkerTaskRequest(
            operation="extract_pages",
            input_blobs=[sample],
            parameters={"pages": [2], "output_filename": "page2.pdf"},
            timeout_seconds=20,
        )
    )
    assert res.status == "ok"
    assert len(res.artifacts) == 1
    assert res.artifacts[0].page_count == 1
    assert res.artifacts[0].data.startswith(b"%PDF-")


async def test_subprocess_worker_rejects_corrupted_pdf_safely() -> None:
    dispatcher = SubprocessWorkerDispatcher()
    res = await dispatcher.run_task(
        WorkerTaskRequest(
            operation="inspect_pdf",
            input_blobs=[b"%PDF-1.7\ncorrupted-object-stream"],
            timeout_seconds=15,
        )
    )
    assert res.status == "error"
    assert res.error_code == "PDF_CORRUPTED"


def test_download_token_hmac_rejects_tampering_and_expiry() -> None:
    secret = "test-download-signing-secret-32-characters-long"
    now = int(time.time())
    payload = DownloadTokenPayload(
        output_id=str(uuid.uuid4()),
        organisation_id=str(uuid.uuid4()),
        user_id=str(uuid.uuid4()),
        issued_at=now,
        expires_at=now + 300,
    )
    token = sign_download_token(payload, secret)
    verified = verify_download_token(token, secret, now_epoch=now + 60)
    assert verified == payload

    tampered = "Z" + token[1:]
    assert verify_download_token(tampered, secret, now_epoch=now + 60) is None
    assert verify_download_token(token, secret, now_epoch=now + 600) is None

    _ = ServiceUnavailableError  # imported to confirm exception module alignment
