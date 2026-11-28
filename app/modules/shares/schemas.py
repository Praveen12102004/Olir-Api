"""Pydantic v2 response schemas for zero-knowledge ephemeral shares."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class CreateShareResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    share_id: uuid.UUID
    expires_at: datetime
    max_downloads: int
    remaining_downloads: int
    byte_size: int
    iv_b64: str
    mime_type: str
    encrypted_filename: str


class ShareMetadataResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    share_id: uuid.UUID
    expires_at: datetime
    max_downloads: int
    remaining_downloads: int
    byte_size: int
    iv_b64: str
    mime_type: str
    encrypted_filename: str
    burned: bool
