"""Business logic and audit logging for lead capture and admin pipeline workflow."""

import hashlib
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.modules.audit.constants import AUDIT_ACTION_LEAD_SUBMITTED, AUDIT_ACTION_LEAD_UPDATED
from app.modules.audit.service import AuditService
from app.modules.leads.models import LeadInquiry
from app.modules.leads.repository import LeadRepository
from app.modules.leads.schemas import (
    AdminLeadListResponse,
    CreateLeadRequest,
    LeadItemResponse,
    UpdateLeadRequest,
)


def _to_dto(row: LeadInquiry) -> LeadItemResponse:
    return LeadItemResponse.model_validate(row)


class LeadService:
    """Handles public lead submission and admin qualification status updates."""

    def __init__(self) -> None:
        self._audit = AuditService()

    async def submit_lead(
        self,
        session: AsyncSession,
        *,
        payload: CreateLeadRequest,
        pepper: str,
        ip_address: str | None,
    ) -> LeadItemResponse:
        ip_hash = (
            hashlib.sha256(f"{pepper}:{ip_address}".encode()).hexdigest()
            if ip_address is not None
            else None
        )
        repo = LeadRepository(session)
        row = await repo.create_lead(
            name=payload.name.strip(),
            email=payload.email,
            company=payload.company.strip() if payload.company else None,
            interest_type=payload.interest_type,
            message=payload.message.strip() if payload.message else None,
            source_path=payload.source_path,
            client_ip_hash=ip_hash,
        )
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_LEAD_SUBMITTED,
            resource_type="lead_inquiry",
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"interest_type": payload.interest_type},
        )
        await session.commit()
        await session.refresh(row)
        return _to_dto(row)

    async def list_leads_for_admin(
        self,
        session: AsyncSession,
        *,
        status_filter: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AdminLeadListResponse:
        repo = LeadRepository(session)
        rows = await repo.list_leads(status_filter=status_filter, limit=limit, offset=offset)
        total, new_count, qualified_count, pipeline_value_cents = await repo.get_summary_counts()
        return AdminLeadListResponse(
            items=[_to_dto(r) for r in rows],
            total=total,
            new_count=new_count,
            qualified_count=qualified_count,
            pipeline_value_cents=pipeline_value_cents,
        )

    async def update_lead(
        self,
        session: AsyncSession,
        *,
        lead_id: uuid.UUID,
        payload: UpdateLeadRequest,
        admin_user_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> LeadItemResponse:
        repo = LeadRepository(session)
        row = await repo.get_lead(lead_id)
        if row is None:
            raise NotFoundError("Lead inquiry not found.", code="LEAD_NOT_FOUND")
        if payload.status is not None:
            row.status = payload.status
        if payload.estimated_deal_cents is not None:
            row.estimated_deal_cents = payload.estimated_deal_cents
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_LEAD_UPDATED,
            resource_type="lead_inquiry",
            actor_user_id=admin_user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={
                "status": row.status,
                "estimated_deal_cents": row.estimated_deal_cents,
            },
        )
        await session.commit()
        await session.refresh(row)
        return _to_dto(row)
