"""Service layer orchestrating zero-knowledge AES-GCM share storage & burn-after-download."""

import base64
import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import BadRequestError, NotFoundError
from app.integrations.storage import StorageProvider, validate_storage_key
from app.modules.shares.models import EphemeralShare
from app.modules.shares.repository import EphemeralShareRepository
from app.modules.shares.schemas import CreateShareResponse, ShareMetadataResponse
from app.shared.uploads import read_bounded_upload
from app.shared.validators import sanitize_display_filename

_SAFE_MIME_DEFAULT = "application/pdf"


class EphemeralShareService:
    """Zero-knowledge ciphertext storage: decryption keys live only inside browser #fragments."""

    def __init__(self, *, storage: StorageProvider, settings: Settings) -> None:
        self._storage = storage
        self._settings = settings

    async def create_share(
        self,
        session: AsyncSession,
        *,
        ciphertext_file: UploadFile,
        iv_b64: str,
        mime_type: str,
        encrypted_filename: str,
        ttl_hours: int,
        max_downloads: int,
    ) -> CreateShareResponse:
        cleaned_iv = iv_b64.strip()
        try:
            padded = cleaned_iv + "=" * (-len(cleaned_iv) % 4)
            decoded_iv = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:
            raise BadRequestError("Invalid AES-GCM IV encoding.", code="INVALID_SHARE_IV") from exc
        if len(decoded_iv) < 12 or len(decoded_iv) > 16:
            raise BadRequestError("AES-GCM IV must be 12..16 bytes.", code="INVALID_SHARE_IV")

        if ttl_hours < 1 or ttl_hours > 72:
            raise BadRequestError("ttl_hours must be between 1 and 72.", code="INVALID_SHARE_TTL")
        if max_downloads < 1 or max_downloads > 25:
            raise BadRequestError(
                "max_downloads must be between 1 and 25.", code="INVALID_SHARE_LIMIT"
            )

        ciphertext_bytes = await read_bounded_upload(
            ciphertext_file,
            self._settings.max_upload_bytes,
            empty_message="Encrypted share payload cannot be empty.",
        )

        share_id = uuid.uuid4()
        storage_key = validate_storage_key(f"shares/{share_id}/cipher.bin")
        await self._storage.put_bytes(
            storage_key,
            ciphertext_bytes,
            content_type="application/octet-stream",
        )

        safe_name = sanitize_display_filename(encrypted_filename, default_ext=".pdf")
        clean_mime = mime_type.strip()[:120] or _SAFE_MIME_DEFAULT
        expires_at = datetime.now(UTC) + timedelta(hours=ttl_hours)

        repo = EphemeralShareRepository(session)
        share = EphemeralShare(
            id=share_id,
            storage_key=storage_key,
            ciphertext_sha256=hashlib.sha256(ciphertext_bytes).hexdigest(),
            encrypted_filename=safe_name,
            mime_type=clean_mime,
            byte_size=len(ciphertext_bytes),
            iv_b64=cleaned_iv,
            remaining_downloads=max_downloads,
            max_downloads=max_downloads,
            expires_at=expires_at,
        )
        await repo.create_share(share)
        await session.commit()

        return CreateShareResponse(
            share_id=share.id,
            expires_at=share.expires_at,
            max_downloads=share.max_downloads,
            remaining_downloads=share.remaining_downloads,
            byte_size=share.byte_size,
            iv_b64=share.iv_b64,
            mime_type=share.mime_type,
            encrypted_filename=share.encrypted_filename,
        )

    async def get_metadata(
        self,
        session: AsyncSession,
        *,
        share_id: uuid.UUID,
    ) -> ShareMetadataResponse:
        repo = EphemeralShareRepository(session)
        share = await repo.get_by_id(share_id)
        if share is None:
            raise NotFoundError("Ephemeral share link not found.", code="SHARE_NOT_FOUND")
        now = datetime.now(UTC)
        is_burned = share.remaining_downloads <= 0 or share.expires_at <= now
        if is_burned:
            await self._storage.delete_object(share.storage_key)
        return ShareMetadataResponse(
            share_id=share.id,
            expires_at=share.expires_at,
            max_downloads=share.max_downloads,
            remaining_downloads=max(0, share.remaining_downloads),
            byte_size=share.byte_size,
            iv_b64=share.iv_b64,
            mime_type=share.mime_type,
            encrypted_filename=share.encrypted_filename,
            burned=is_burned,
        )

    async def consume_ciphertext(
        self,
        session: AsyncSession,
        *,
        share_id: uuid.UUID,
    ) -> tuple[bytes, EphemeralShare]:
        repo = EphemeralShareRepository(session)
        now = datetime.now(UTC)
        consumed = await repo.consume_download_atomically(share_id, now)
        if consumed is None:
            existing = await repo.get_by_id(share_id)
            if existing is not None:
                await self._storage.delete_object(existing.storage_key)
            raise NotFoundError(
                "Ephemeral share expired or already burned.",
                code="SHARE_BURNED_OR_EXPIRED",
            )

        try:
            ciphertext = await self._storage.get_bytes(consumed.storage_key)
        except (FileNotFoundError, NotFoundError) as exc:
            await session.rollback()
            raise NotFoundError(
                "Ephemeral share payload is no longer available.",
                code="SHARE_BURNED_OR_EXPIRED",
            ) from exc

        if consumed.remaining_downloads <= 0:
            await self._storage.delete_object(consumed.storage_key)
        await session.commit()
        return ciphertext, consumed
