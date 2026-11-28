"""Business logic and moderation orchestration for user reviews."""

import hashlib
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.modules.audit.constants import (
    AUDIT_ACTION_REVIEW_MODERATED,
    AUDIT_ACTION_REVIEW_SUBMITTED,
)
from app.modules.audit.service import AuditService
from app.modules.reviews.models import Review
from app.modules.reviews.repository import ReviewRepository
from app.modules.reviews.schemas import (
    CreateReviewRequest,
    ModerateReviewRequest,
    ReviewItemResponse,
    ReviewListResponse,
)


def _to_dto(row: Review) -> ReviewItemResponse:
    return ReviewItemResponse.model_validate(row)


class ReviewService:
    """Service orchestrating public review listing, submission, and admin moderation."""

    def __init__(self) -> None:
        self._audit = AuditService()

    async def list_public_reviews(
        self,
        session: AsyncSession,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> ReviewListResponse:
        repo = ReviewRepository(session)
        rows = await repo.list_reviews(include_non_published=False, limit=limit, offset=offset)
        total_published, avg_rating = await repo.get_published_aggregate()
        return ReviewListResponse(
            items=[_to_dto(r) for r in rows],
            total_published=total_published,
            average_rating=avg_rating,
        )

    async def list_all_for_admin(
        self,
        session: AsyncSession,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> ReviewListResponse:
        repo = ReviewRepository(session)
        rows = await repo.list_reviews(include_non_published=True, limit=limit, offset=offset)
        total_published, avg_rating = await repo.get_published_aggregate()
        return ReviewListResponse(
            items=[_to_dto(r) for r in rows],
            total_published=total_published,
            average_rating=avg_rating,
        )

    async def submit_review(
        self,
        session: AsyncSession,
        *,
        payload: CreateReviewRequest,
        pepper: str,
        author_user_id: uuid.UUID | None = None,
        ip_address: str | None = None,
    ) -> ReviewItemResponse:
        ip_hash = (
            hashlib.sha256(f"{pepper}:{ip_address}".encode()).hexdigest() if ip_address else None
        )
        repo = ReviewRepository(session)
        row = await repo.create(
            author_name=payload.author_name,
            rating=payload.rating,
            tool_used=payload.tool_used,
            comment=payload.comment,
            author_user_id=author_user_id,
            client_ip_hash=ip_hash,
        )
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_REVIEW_SUBMITTED,
            resource_type="review",
            actor_user_id=author_user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"rating": payload.rating, "tool_used": payload.tool_used},
        )
        await session.commit()
        await session.refresh(row)
        return _to_dto(row)

    async def moderate_review(
        self,
        session: AsyncSession,
        *,
        review_id: uuid.UUID,
        payload: ModerateReviewRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> ReviewItemResponse:
        repo = ReviewRepository(session)
        row = await repo.get_by_id(review_id)
        if row is None:
            raise NotFoundError("Review record not found.", code="REVIEW_NOT_FOUND")
        prev_status = row.moderation_status
        row.moderation_status = payload.moderation_status
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_REVIEW_MODERATED,
            resource_type="review",
            actor_user_id=admin_user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={
                "previous_status": prev_status,
                "new_status": payload.moderation_status,
            },
        )
        await session.commit()
        await session.refresh(row)
        return _to_dto(row)
