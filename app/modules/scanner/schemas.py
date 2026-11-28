"""Pydantic v2 schemas for mobile-to-desktop QR document scanner rooms."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ScannerFrameInfo(BaseModel):
    frame_id: str
    width: int
    height: int
    byte_size: int
    captured_at: str


class CreateScannerRoomResponse(BaseModel):
    room_id: uuid.UUID
    pairing_token: str
    mobile_path: str
    qr_payload: str
    qr_svg: str
    expires_at: datetime
    max_frames: int


class ScannerRoomFramesResponse(BaseModel):
    room_id: uuid.UUID
    frame_count: int
    max_frames: int
    expires_at: datetime
    closed: bool
    frames: list[ScannerFrameInfo]


class ScannerUploadFrameResponse(BaseModel):
    room_id: uuid.UUID
    frame: ScannerFrameInfo
    frame_count: int


class ScannerAssemblePdfRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=16, max_length=128)
    output_filename: str | None = Field(default=None, max_length=180)
