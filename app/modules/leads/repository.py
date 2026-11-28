"""Typed SQLAlchemy repository for app.lead_inquiries."""

import uuid

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.leads.models import LeadInquiry


class LeadRepository:
    """Data access layer strictly scoped to app.lead_inquiries."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_lead(
        self,
        *,
        name: str,
        email: str,
        company: str | None,
        interest_type: str,
        message: str | None,
        source_path: str,
        client_ip_hash: str | None,
    ) -> LeadInquiry:
        row = LeadInquiry(
            name=name,
            email=email,
            company=company,
            interest_type=interest_type,
            message=message,
            source_path=source_path,
            estimated_deal_cents=0,
            status="new",
            client_ip_hash=client_ip_hash,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_lead(self, lead_id: uuid.UUID) -> LeadInquiry | None:
        row: LeadInquiry | None = await self._session.scalar(
            select(LeadInquiry).where(LeadInquiry.id == lead_id)
        )
        return row

    async def list_leads(
        self,
        *,
        status_filter: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[LeadInquiry]:
        stmt = select(LeadInquiry)
        if status_filter is not None:
            stmt = stmt.where(LeadInquiry.status == status_filter)
        stmt = stmt.order_by(LeadInquiry.created_at.desc()).limit(limit).offset(offset)
        res = await self._session.scalars(stmt)
        return list(res.all())

    async def get_summary_counts(self) -> tuple[int, int, int, int]:
        stmt = select(
            func.count(LeadInquiry.id),
            func.coalesce(
                func.sum(case((LeadInquiry.status == "new", 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(case((LeadInquiry.status == "qualified", 1), else_=0)),
                0,
            ),
            func.coalesce(
                func.sum(
                    case(
                        (LeadInquiry.status != "archived", LeadInquiry.estimated_deal_cents),
                        else_=0,
                    )
                ),
                0,
            ),
        )
        row = (await self._session.execute(stmt)).one()
        return (
            int(row[0] or 0),
            int(row[1] or 0),
            int(row[2] or 0),
            int(row[3] or 0),
        )
