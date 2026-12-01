"""In-memory WebSocket broadcast hub pushing scanned frames immediately to paired desktops."""

import asyncio
import uuid
from collections import defaultdict
from typing import Any

from fastapi import WebSocket


class RoomBroadcastHub:
    """Thread/task-safe ephemeral WebSocket room registry for scanner pairing notifications."""

    def __init__(self) -> None:
        self._rooms: dict[uuid.UUID, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def register(self, room_id: uuid.UUID, ws: WebSocket, *, max_sockets: int = 8) -> bool:
        async with self._lock:
            room_sockets = self._rooms[room_id]
            if len(room_sockets) >= max_sockets:
                return False
            room_sockets.add(ws)
            return True

    async def unregister(self, room_id: uuid.UUID, ws: WebSocket) -> None:
        async with self._lock:
            sockets = self._rooms.get(room_id)
            if sockets is None:
                return
            sockets.discard(ws)
            if not sockets:
                self._rooms.pop(room_id, None)

    async def broadcast(self, room_id: uuid.UUID, event: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._rooms.get(room_id, ()))
        if not targets:
            return
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(event)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                sockets = self._rooms.get(room_id)
                if sockets is not None:
                    for dead in stale:
                        sockets.discard(dead)


scanner_ws_hub = RoomBroadcastHub()
