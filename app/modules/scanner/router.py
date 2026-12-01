"""REST & WebSocket routes for QR mobile-to-desktop document scanner rooms."""

import uuid
from typing import Annotated

from fastapi import (
    APIRouter,
    Form,
    Query,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.params import File

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.modules.scanner.schemas import (
    CreateScannerRoomResponse,
    ScannerAssemblePdfRequest,
    ScannerRoomFramesResponse,
    ScannerUploadFrameResponse,
)
from app.modules.scanner.service import ScannerService
from app.modules.scanner.ws_hub import scanner_ws_hub

router = APIRouter(prefix="/scanner", tags=["QR Mobile Scanner"])


@router.post(
    "/rooms",
    response_model=CreateScannerRoomResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a 10-minute QR mobile-to-desktop scanner room",
)
async def create_scanner_room(
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
    origin_hint: Annotated[str | None, Query(max_length=200)] = None,
) -> CreateScannerRoomResponse:
    return await ScannerService(storage=storage, settings=settings).create_room(
        db_session,
        origin_hint=origin_hint,
    )


@router.post(
    "/rooms/{room_id}/frames",
    response_model=ScannerUploadFrameResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and sanitize one captured document image from mobile camera",
)
async def upload_scanner_frame(
    room_id: uuid.UUID,
    token: Annotated[str, Form(..., min_length=16, max_length=128)],
    image: Annotated[UploadFile, File(...)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
) -> ScannerUploadFrameResponse:
    return await ScannerService(storage=storage, settings=settings).upload_frame(
        db_session,
        room_id=room_id,
        token=token,
        image_file=image,
    )


@router.get(
    "/rooms/{room_id}/frames",
    response_model=ScannerRoomFramesResponse,
    summary="List captured sanitized frames inside an active scanner room",
)
async def list_scanner_frames(
    room_id: uuid.UUID,
    token: Annotated[str, Query(..., min_length=16, max_length=128)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
) -> ScannerRoomFramesResponse:
    return await ScannerService(storage=storage, settings=settings).list_frames(
        db_session,
        room_id=room_id,
        token=token,
    )


@router.get(
    "/rooms/{room_id}/frames/{frame_id}/content",
    response_class=Response,
    summary="Fetch one sanitized JPEG camera capture",
)
async def get_scanner_frame_content(
    room_id: uuid.UUID,
    frame_id: str,
    token: Annotated[str, Query(..., min_length=16, max_length=128)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
) -> Response:
    jpg_bytes = await ScannerService(storage=storage, settings=settings).get_frame_bytes(
        db_session,
        room_id=room_id,
        frame_id=frame_id,
        token=token,
    )
    return Response(
        content=jpg_bytes,
        media_type="image/jpeg",
        headers={"Cache-Control": "no-store"},
    )


@router.post(
    "/rooms/{room_id}/assemble-pdf",
    response_class=Response,
    summary="Build a crisp PDF document from all captured room frames via isolated worker",
)
async def assemble_scanner_pdf(
    room_id: uuid.UUID,
    payload: ScannerAssemblePdfRequest,
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> Response:
    pdf_bytes, safe_name = await ScannerService(
        storage=storage, settings=settings, dispatcher=dispatcher
    ).assemble_pdf(
        db_session,
        room_id=room_id,
        token=payload.token,
        output_filename=payload.output_filename,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{safe_name}"',
        },
    )


@router.delete(
    "/rooms/{room_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Close scanner room and purge temporary camera frames",
)
async def close_scanner_room(
    room_id: uuid.UUID,
    token: Annotated[str, Query(..., min_length=16, max_length=128)],
    db_session: DbSession,
    settings: AppSettings,
    storage: StorageDep,
) -> None:
    await ScannerService(storage=storage, settings=settings).close_room(
        db_session,
        room_id=room_id,
        token=token,
    )


@router.websocket("/ws/{room_id}")
async def scanner_room_websocket(
    websocket: WebSocket,
    room_id: uuid.UUID,
    token: Annotated[str, Query(min_length=16, max_length=128)],
) -> None:
    db_manager = websocket.app.state.db_manager
    settings = websocket.app.state.settings
    storage = websocket.app.state.storage_provider

    origin = websocket.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
        await websocket.close(code=1008)
        return

    try:
        async with db_manager.session_factory() as session:
            await ScannerService(storage=storage, settings=settings).verify_room_token(
                session,
                room_id=room_id,
                token=token,
            )
    except Exception:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    registered = await scanner_ws_hub.register(room_id, websocket, max_sockets=8)
    if not registered:
        await websocket.close(code=1013)
        return
    try:
        await websocket.send_json({"type": "connected", "room_id": str(room_id)})
        while True:
            msg = await websocket.receive_text()
            if len(msg) > 256:
                await websocket.close(code=1009)
                return
            if msg == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        pass
    finally:
        await scanner_ws_hub.unregister(room_id, websocket)
