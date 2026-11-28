"""Service layer for ephemeral QR mobile-to-desktop document scanner rooms."""

import hashlib
import hmac
import io
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import qrcode
import qrcode.image.svg
from fastapi import UploadFile
from PIL import Image, ImageOps, UnidentifiedImageError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import (
    BadRequestError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
)
from app.integrations.storage import StorageProvider, validate_storage_key
from app.modules.scanner.models import ScannerRoom
from app.modules.scanner.repository import ScannerRoomRepository
from app.modules.scanner.schemas import (
    CreateScannerRoomResponse,
    ScannerFrameInfo,
    ScannerRoomFramesResponse,
    ScannerUploadFrameResponse,
)
from app.modules.scanner.ws_hub import scanner_ws_hub
from app.shared.uploads import read_bounded_upload
from app.shared.validators import sanitize_display_filename
from app.workers.contracts import WorkerDispatcher, WorkerTaskRequest

_ROOM_TTL_MINUTES = 10
_MAX_FRAMES_PER_ROOM = 20
_MAX_FRAME_UPLOAD_BYTES = 12 * 1024 * 1024
_MAX_FRAME_DIMENSION = 2600


def _hash_pairing_token(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def _sanitize_client_origin(origin_hint: str | None) -> str:
    if not origin_hint:
        return ""
    parsed = urlparse(origin_hint.strip())
    if parsed.scheme in {"http", "https"} and parsed.netloc and "@" not in parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _render_qr_svg(payload: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
        image_factory=qrcode.image.svg.SvgPathImage,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image()
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def _sanitize_frame_jpeg(raw_bytes: bytes) -> tuple[bytes, int, int]:
    """Decode uploaded image safely, strip EXIF/GPS metadata, auto-orient & encode JPEG."""
    prev_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = 45_000_000
    try:
        with Image.open(io.BytesIO(raw_bytes)) as src_img:
            oriented = ImageOps.exif_transpose(src_img)
            rgb = oriented.convert("RGB")
            w, h = rgb.size
            if max(w, h) > _MAX_FRAME_DIMENSION:
                rgb.thumbnail(
                    (_MAX_FRAME_DIMENSION, _MAX_FRAME_DIMENSION),
                    Image.Resampling.LANCZOS,
                )
                w, h = rgb.size
            out_buf = io.BytesIO()
            rgb.save(out_buf, format="JPEG", quality=88, optimize=True)
            return out_buf.getvalue(), w, h
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, ValueError) as exc:
        raise BadRequestError(
            "Uploaded camera capture must be a valid JPEG or PNG image.",
            code="INVALID_SCAN_IMAGE",
        ) from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_limit


class ScannerService:
    """Ephemeral QR scanner room lifecycle and sanitized camera frame bridge."""

    def __init__(
        self,
        *,
        storage: StorageProvider,
        settings: Settings,
        dispatcher: WorkerDispatcher | None = None,
    ) -> None:
        self._storage = storage
        self._settings = settings
        self._dispatcher = dispatcher

    def _assert_active_authorized_room(self, room: ScannerRoom | None, token: str) -> ScannerRoom:
        if room is None:
            raise NotFoundError("Scanner room not found.", code="SCANNER_ROOM_NOT_FOUND")
        now = datetime.now(UTC)
        if room.closed_at is not None or room.expires_at <= now:
            raise NotFoundError(
                "Scanner room has expired or been closed.",
                code="SCANNER_ROOM_EXPIRED",
            )
        expected_hash = room.pairing_token_hash
        supplied_hash = _hash_pairing_token(token)
        if not hmac.compare_digest(expected_hash, supplied_hash):
            raise ForbiddenError("Invalid scanner pairing token.", code="INVALID_SCANNER_TOKEN")
        return room

    async def create_room(
        self,
        session: AsyncSession,
        *,
        origin_hint: str | None = None,
    ) -> CreateScannerRoomResponse:
        room_id = uuid.uuid4()
        pairing_token = secrets.token_urlsafe(24)
        expires_at = datetime.now(UTC) + timedelta(minutes=_ROOM_TTL_MINUTES)

        room = ScannerRoom(
            id=room_id,
            pairing_token_hash=_hash_pairing_token(pairing_token),
            frame_count=0,
            frames_json=[],
            expires_at=expires_at,
        )
        repo = ScannerRoomRepository(session)
        await repo.create_room(room)
        await session.commit()

        mobile_path = f"/mobile-scan/{room_id}#t={pairing_token}"
        clean_origin = _sanitize_client_origin(origin_hint)
        qr_payload = f"{clean_origin}{mobile_path}" if clean_origin else mobile_path
        qr_svg = _render_qr_svg(qr_payload)

        return CreateScannerRoomResponse(
            room_id=room_id,
            pairing_token=pairing_token,
            mobile_path=mobile_path,
            qr_payload=qr_payload,
            qr_svg=qr_svg,
            expires_at=expires_at,
            max_frames=_MAX_FRAMES_PER_ROOM,
        )

    async def verify_room_token(
        self,
        session: AsyncSession,
        *,
        room_id: uuid.UUID,
        token: str,
    ) -> ScannerRoom:
        repo = ScannerRoomRepository(session)
        room = await repo.get_by_id(room_id)
        return self._assert_active_authorized_room(room, token)

    async def upload_frame(
        self,
        session: AsyncSession,
        *,
        room_id: uuid.UUID,
        token: str,
        image_file: UploadFile,
    ) -> ScannerUploadFrameResponse:
        repo = ScannerRoomRepository(session)
        room = self._assert_active_authorized_room(await repo.get_by_id(room_id), token)
        if len(room.frames_json) >= _MAX_FRAMES_PER_ROOM:
            raise BadRequestError(
                f"Scanner room reached the {_MAX_FRAMES_PER_ROOM}-page capture limit.",
                code="SCANNER_FRAME_LIMIT_EXCEEDED",
            )

        raw_bytes = await read_bounded_upload(
            image_file,
            min(_MAX_FRAME_UPLOAD_BYTES, self._settings.max_upload_bytes),
            empty_message="Captured scan image cannot be empty.",
        )
        clean_jpeg, width, height = _sanitize_frame_jpeg(raw_bytes)

        frame_id = f"f_{uuid.uuid4().hex[:12]}"
        storage_key = validate_storage_key(f"scanner/{room_id}/{frame_id}.jpg")
        await self._storage.put_bytes(storage_key, clean_jpeg, content_type="image/jpeg")

        captured_at = datetime.now(UTC).isoformat()
        frame_record: dict[str, Any] = {
            "frame_id": frame_id,
            "storage_key": storage_key,
            "width": width,
            "height": height,
            "byte_size": len(clean_jpeg),
            "captured_at": captured_at,
        }
        updated_frames = [*room.frames_json, frame_record]
        await repo.update_frames(room, updated_frames)
        await session.commit()

        info = ScannerFrameInfo(
            frame_id=frame_id,
            width=width,
            height=height,
            byte_size=len(clean_jpeg),
            captured_at=captured_at,
        )
        await scanner_ws_hub.broadcast(
            room_id,
            {
                "type": "frame_added",
                "room_id": str(room_id),
                "frame": info.model_dump(),
                "frame_count": len(updated_frames),
            },
        )
        return ScannerUploadFrameResponse(
            room_id=room_id,
            frame=info,
            frame_count=len(updated_frames),
        )

    async def list_frames(
        self,
        session: AsyncSession,
        *,
        room_id: uuid.UUID,
        token: str,
    ) -> ScannerRoomFramesResponse:
        repo = ScannerRoomRepository(session)
        room = self._assert_active_authorized_room(await repo.get_by_id(room_id), token)
        frames = [
            ScannerFrameInfo(
                frame_id=str(item["frame_id"]),
                width=int(item["width"]),
                height=int(item["height"]),
                byte_size=int(item["byte_size"]),
                captured_at=str(item["captured_at"]),
            )
            for item in room.frames_json
        ]
        return ScannerRoomFramesResponse(
            room_id=room.id,
            frame_count=len(frames),
            max_frames=_MAX_FRAMES_PER_ROOM,
            expires_at=room.expires_at,
            closed=room.closed_at is not None,
            frames=frames,
        )

    async def get_frame_bytes(
        self,
        session: AsyncSession,
        *,
        room_id: uuid.UUID,
        frame_id: str,
        token: str,
    ) -> bytes:
        repo = ScannerRoomRepository(session)
        room = self._assert_active_authorized_room(await repo.get_by_id(room_id), token)
        match = next((item for item in room.frames_json if item.get("frame_id") == frame_id), None)
        if match is None:
            raise NotFoundError("Scanned frame not found in room.", code="SCANNER_FRAME_NOT_FOUND")
        try:
            return await self._storage.get_bytes(str(match["storage_key"]))
        except (FileNotFoundError, NotFoundError) as exc:
            raise NotFoundError(
                "Scanned frame expired from storage.", code="SCANNER_FRAME_MISSING"
            ) from exc

    async def assemble_pdf(
        self,
        session: AsyncSession,
        *,
        room_id: uuid.UUID,
        token: str,
        output_filename: str | None = None,
    ) -> tuple[bytes, str]:
        if self._dispatcher is None:
            raise ServiceUnavailableError(
                "Worker dispatcher unavailable for scanner PDF assembly.",
                code="WORKER_UNAVAILABLE",
            )
        repo = ScannerRoomRepository(session)
        room = self._assert_active_authorized_room(await repo.get_by_id(room_id), token)
        if not room.frames_json:
            raise BadRequestError("No captured scan frames exist in this room.", code="EMPTY_ROOM")

        image_blobs: list[bytes] = []
        for item in room.frames_json:
            image_blobs.append(await self._storage.get_bytes(str(item["storage_key"])))

        out_name = sanitize_display_filename(
            output_filename or "mobile_scan.pdf", default_ext=".pdf"
        )
        result = await self._dispatcher.run_task(
            WorkerTaskRequest(
                operation="images_to_pdf",
                input_blobs=image_blobs,
                parameters={"output_filename": out_name},
                max_upload_bytes=self._settings.max_upload_bytes,
                max_pdf_pages=self._settings.max_pdf_pages,
                max_merge_files=_MAX_FRAMES_PER_ROOM,
                timeout_seconds=self._settings.processing_timeout_seconds,
            )
        )
        if result.status != "ok" or not result.artifacts:
            raise BadRequestError(
                result.error_message or "Failed to assemble scanned pages into PDF.",
                code=result.error_code or "SCANNER_PDF_BUILD_FAILED",
            )
        return result.artifacts[0].data, out_name

    async def close_room(
        self,
        session: AsyncSession,
        *,
        room_id: uuid.UUID,
        token: str,
    ) -> None:
        repo = ScannerRoomRepository(session)
        room = self._assert_active_authorized_room(await repo.get_by_id(room_id), token)
        for item in room.frames_json:
            key = str(item.get("storage_key") or "")
            if key:
                await self._storage.delete_object(key)
        await repo.close_room(room, datetime.now(UTC))
        await session.commit()
        await scanner_ws_hub.broadcast(
            room_id,
            {"type": "room_closed", "room_id": str(room_id)},
        )
