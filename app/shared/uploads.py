"""Shared bounded multipart upload helper preventing unbounded memory buffering."""

from fastapi import UploadFile

from app.core.exceptions import BadRequestError, PayloadTooLargeError


async def read_bounded_upload(
    upload: UploadFile,
    max_bytes: int,
    *,
    chunk_size: int = 262_144,
    empty_message: str = "Empty file uploaded.",
) -> bytes:
    """Stream UploadFile up to max_bytes, raising PayloadTooLargeError on overflow."""
    total = 0
    chunks: list[bytes] = []
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded payload exceeds limit of {max_bytes} bytes.",
                code="PAYLOAD_TOO_LARGE",
            )
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise BadRequestError(empty_message, code="EMPTY_FILE")
    return data
