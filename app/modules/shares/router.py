"""FastAPI endpoints for zero-knowledge client-encrypted ephemeral file sharing."""

import uuid
from typing import Annotated

from fastapi import APIRouter, File, Form, Response, UploadFile, status

from app.api.dependencies import AppSettings, DbSession, StorageDep
from app.core.exceptions import ServiceUnavailableError
from app.modules.administration.service import AdministrationService
from app.modules.shares.schemas import CreateShareResponse, ShareMetadataResponse
from app.modules.shares.service import EphemeralShareService

router = APIRouter(prefix="/shares", tags=["Zero-Knowledge Shares"])


@router.post(
    "",
    response_model=CreateShareResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload client-encrypted AES-256-GCM ciphertext for burn-after-download sharing",
)
async def create_ephemeral_share(
    ciphertext: Annotated[UploadFile, File(...)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
    iv_b64: Annotated[str, Form(..., min_length=12, max_length=64)],
    mime_type: Annotated[str, Form(max_length=120)] = "application/pdf",
    encrypted_filename: Annotated[str, Form(max_length=255)] = "document.pdf",
    ttl_hours: Annotated[int, Form(ge=1, le=72)] = 24,
    max_downloads: Annotated[int, Form(ge=1, le=25)] = 1,
) -> CreateShareResponse:
    if not await AdministrationService.is_control_enabled(
        db_session, "zero_knowledge_shares_enabled"
    ):
        raise ServiceUnavailableError(
            "Ephemeral sharing is temporarily paused by administrators.",
            code="SHARES_DISABLED",
        )
    return await EphemeralShareService(storage=storage, settings=settings).create_share(
        db_session,
        ciphertext_file=ciphertext,
        iv_b64=iv_b64,
        mime_type=mime_type,
        encrypted_filename=encrypted_filename,
        ttl_hours=ttl_hours,
        max_downloads=max_downloads,
    )


@router.get(
    "/{share_id}",
    response_model=ShareMetadataResponse,
    summary="Inspect non-secret metadata and burn state of an ephemeral share",
)
async def get_share_metadata(
    share_id: uuid.UUID,
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
) -> ShareMetadataResponse:
    return await EphemeralShareService(storage=storage, settings=settings).get_metadata(
        db_session,
        share_id=share_id,
    )


@router.post(
    "/{share_id}/consume",
    response_class=Response,
    summary="Atomically consume 1 download credit and stream encrypted ciphertext bytes",
)
async def consume_share_ciphertext(
    share_id: uuid.UUID,
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
) -> Response:
    ciphertext, share = await EphemeralShareService(
        storage=storage, settings=settings
    ).consume_ciphertext(
        db_session,
        share_id=share_id,
    )
    return Response(
        content=ciphertext,
        media_type="application/octet-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Share-IV-B64": share.iv_b64,
            "X-Share-Mime-Type": share.mime_type,
            "X-Share-Filename": share.encrypted_filename,
            "X-Share-Remaining-Downloads": str(share.remaining_downloads),
        },
    )
