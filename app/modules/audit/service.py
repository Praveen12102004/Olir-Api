"""Service layer for append-only audit event recording."""

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.logging import request_id_ctx
from app.modules.audit.repository import AuditRepository


class AuditService:
    """Coordinates security and administrative audit trail persistence."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession] | None = None) -> None:
        self._session_factory = session_factory

    async def record_event(
        self,
        session: AsyncSession,
        *,
        action: str,
        resource_type: str,
        organisation_id: uuid.UUID | None = None,
        actor_user_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        ip_address: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Append an audit record inside the caller's active DB transaction."""
        repo = AuditRepository(session)
        await repo.create_event(
            organisation_id=organisation_id,
            actor_user_id=actor_user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id_ctx.get(),
            ip_address=ip_address,
            metadata=metadata,
        )

    async def record_standalone_event(
        self,
        *,
        action: str,
        resource_type: str,
        organisation_id: uuid.UUID | None = None,
        actor_user_id: uuid.UUID | None = None,
        resource_id: uuid.UUID | None = None,
        ip_address: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Persist a security event in an isolated transaction (survives outer rollback)."""
        if self._session_factory is None:
            return
        async with self._session_factory() as standalone_session:
            repo = AuditRepository(standalone_session)
            await repo.create_event(
                organisation_id=organisation_id,
                actor_user_id=actor_user_id,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                request_id=request_id_ctx.get(),
                ip_address=ip_address,
                metadata=metadata,
            )
            await standalone_session.commit()
