"""Typed SQLAlchemy repository for app.workflow_templates."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.workflows.models import WorkflowTemplate


class WorkflowRepository:
    """Data access layer scoped strictly to app.workflow_templates."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        organisation_id: uuid.UUID,
        created_by_user_id: uuid.UUID,
        name: str,
        description: str | None,
        steps: list[dict[str, Any]],
    ) -> WorkflowTemplate:
        row = WorkflowTemplate(
            organisation_id=organisation_id,
            created_by_user_id=created_by_user_id,
            name=name,
            description=description,
            steps=steps,
            is_active=True,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def list_for_org(self, organisation_id: uuid.UUID) -> list[WorkflowTemplate]:
        stmt = (
            select(WorkflowTemplate)
            .where(
                WorkflowTemplate.organisation_id == organisation_id,
                WorkflowTemplate.is_active.is_(True),
            )
            .order_by(WorkflowTemplate.created_at.desc())
        )
        return list((await self._session.scalars(stmt)).all())

    async def get_for_org(
        self, *, organisation_id: uuid.UUID, workflow_id: uuid.UUID
    ) -> WorkflowTemplate | None:
        stmt = select(WorkflowTemplate).where(
            WorkflowTemplate.id == workflow_id,
            WorkflowTemplate.organisation_id == organisation_id,
            WorkflowTemplate.is_active.is_(True),
        )
        row: WorkflowTemplate | None = await self._session.scalar(stmt)
        return row
