"""Typed async repository for QR scanner pairing rooms."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.scanner.models import ScannerRoom


class ScannerRoomRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_room(self, room: ScannerRoom) -> ScannerRoom:
        self._session.add(room)
        await self._session.flush()
        return room

    async def get_by_id(self, room_id: uuid.UUID) -> ScannerRoom | None:
        res = await self._session.execute(select(ScannerRoom).where(ScannerRoom.id == room_id))
        return res.scalar_one_or_none()

    async def update_frames(
        self,
        room: ScannerRoom,
        frames_json: list[dict[str, Any]],
    ) -> ScannerRoom:
        room.frames_json = list(frames_json)
        room.frame_count = len(frames_json)
        await self._session.flush()
        return room

    async def close_room(self, room: ScannerRoom, closed_at: datetime) -> ScannerRoom:
        room.closed_at = closed_at
        room.frames_json = []
        room.frame_count = 0
        await self._session.flush()
        return room
