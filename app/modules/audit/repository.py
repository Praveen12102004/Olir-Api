"""Append-only repository for app.audit_logs (no update or delete methods permitted)."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.audit.models import AuditLog


class AuditRepository:
    """Append-only persistence and read queries for audit logs."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_event(
        self,
        *,
        action: str,
        resource_type: str,
        organisation_id: uuid.UUID | None = None,
        actor_user_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        request_id: str | None = None,
        ip_address: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLog:
        """Append an immutable audit log entry."""
        entry = AuditLog(
            organisation_id=organisation_id,
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            ip_address=ip_address,
            metadata_=metadata or {},
        )
        self._session.add(entry)
        await self._session.flush()
        return entry

    async def list_for_organisation(
        self,
        organisation_id: uuid.UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditLog]:
        """Query newest audit entries scoped to a specific organisation."""
        stmt = (
            select(AuditLog)
            .where(AuditLog.organisation_id == organisation_id)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())
