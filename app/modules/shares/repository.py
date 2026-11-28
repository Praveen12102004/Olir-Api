"""Typed async repository for atomic zero-knowledge ephemeral shares."""

import uuid
from datetime import datetime

from sqlalchemy import case, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.shares.models import EphemeralShare


class EphemeralShareRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_share(self, share: EphemeralShare) -> EphemeralShare:
        self._session.add(share)
        await self._session.flush()
        return share

    async def get_by_id(self, share_id: uuid.UUID) -> EphemeralShare | None:
        res = await self._session.execute(
            select(EphemeralShare).where(EphemeralShare.id == share_id)
        )
        return res.scalar_one_or_none()

    async def consume_download_atomically(
        self,
        share_id: uuid.UUID,
        now: datetime,
    ) -> EphemeralShare | None:
        """Atomically decrement remaining_downloads when share is active and unexpired."""
        stmt = (
            update(EphemeralShare)
            .where(
                EphemeralShare.id == share_id,
                EphemeralShare.remaining_downloads > 0,
                EphemeralShare.expires_at > now,
            )
            .values(
                remaining_downloads=EphemeralShare.remaining_downloads - 1,
                consumed_at=case(
                    (EphemeralShare.remaining_downloads == 1, now),
                    else_=EphemeralShare.consumed_at,
                ),
            )
            .returning(EphemeralShare)
        )
        res = await self._session.execute(stmt)
        return res.scalar_one_or_none()
