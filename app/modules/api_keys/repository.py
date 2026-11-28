"""Typed repository for app.partner_api_keys."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.api_keys.models import PartnerApiKey


class PartnerApiKeyRepository:
    """Data access layer strictly scoped to app.partner_api_keys."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_request(
        self,
        *,
        company_name: str,
        contact_email: str,
        use_case: str | None,
        plan_tier: str,
        placeholder_hash: str,
        monthly_price_cents: int,
        rate_limit_per_minute: int,
    ) -> PartnerApiKey:
        row = PartnerApiKey(
            company_name=company_name,
            contact_email=contact_email,
            use_case=use_case,
            key_prefix="pending",
            key_hash=placeholder_hash,
            plan_tier=plan_tier,
            approval_status="pending",
            monthly_price_cents=monthly_price_cents,
            rate_limit_per_minute=rate_limit_per_minute,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_by_id(self, key_id: uuid.UUID) -> PartnerApiKey | None:
        row: PartnerApiKey | None = await self._session.scalar(
            select(PartnerApiKey).where(PartnerApiKey.id == key_id)
        )
        return row

    async def get_approved_by_hash(self, key_hash: str) -> PartnerApiKey | None:
        row: PartnerApiKey | None = await self._session.scalar(
            select(PartnerApiKey).where(
                PartnerApiKey.key_hash == key_hash,
                PartnerApiKey.approval_status == "approved",
            )
        )
        return row

    async def list_all(self) -> list[PartnerApiKey]:
        res = await self._session.scalars(
            select(PartnerApiKey).order_by(PartnerApiKey.created_at.desc())
        )
        return list(res.all())

    async def count_stats(self) -> tuple[int, int, int]:
        row = (
            await self._session.execute(
                select(
                    func.coalesce(func.sum(PartnerApiKey.requests_count), 0),
                    func.count(PartnerApiKey.id),
                )
            )
        ).one()
        return int(row[0] or 0), int(row[1] or 0), 0
