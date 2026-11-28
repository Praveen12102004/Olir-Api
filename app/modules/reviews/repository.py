"""Typed SQLAlchemy repository for public and moderated reviews."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.reviews.models import Review


class ReviewRepository:
    """Data access layer for app.reviews."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        author_name: str,
        rating: int,
        tool_used: str,
        comment: str,
        author_user_id: uuid.UUID | None = None,
        client_ip_hash: str | None = None,
    ) -> Review:
        row = Review(
            author_user_id=author_user_id,
            author_name=author_name,
            rating=rating,
            tool_used=tool_used,
            comment=comment,
            moderation_status="published",
            client_ip_hash=client_ip_hash,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_by_id(self, review_id: uuid.UUID) -> Review | None:
        stmt = select(Review).where(Review.id == review_id)
        row: Review | None = await self._session.scalar(stmt)
        return row

    async def list_reviews(
        self,
        *,
        include_non_published: bool = False,
        limit: int = 20,
        offset: int = 0,
    ) -> list[Review]:
        stmt = select(Review)
        if not include_non_published:
            stmt = stmt.where(Review.moderation_status == "published")
        stmt = stmt.order_by(Review.created_at.desc()).limit(limit).offset(offset)
        result = await self._session.scalars(stmt)
        return list(result.all())

    async def get_published_aggregate(self) -> tuple[int, float]:
        stmt = select(
            func.count(Review.id),
            func.coalesce(func.avg(Review.rating), 0.0),
        ).where(Review.moderation_status == "published")
        row = (await self._session.execute(stmt)).one()
        count = int(row[0] or 0)
        avg = round(float(row[1] or 0.0), 2)
        return count, avg
