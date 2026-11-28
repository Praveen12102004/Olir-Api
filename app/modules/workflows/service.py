"""Service layer orchestrating multi-step PDF workflow templates and pipeline jobs."""

import uuid
from typing import Any, cast

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import BadRequestError, NotFoundError
from app.integrations.storage import StorageProvider
from app.modules.audit.constants import (
    AUDIT_ACTION_WORKFLOW_CREATED,
    AUDIT_ACTION_WORKFLOW_DELETED,
    AUDIT_ACTION_WORKFLOW_EXECUTED,
)
from app.modules.audit.service import AuditService
from app.modules.organisations.service import OrganisationService
from app.modules.processing.schemas import ProcessingJobDetailResponse
from app.modules.processing.service import ProcessingService
from app.modules.workflows.repository import WorkflowRepository
from app.modules.workflows.schemas import (
    CreateWorkflowTemplateRequest,
    RunWorkflowRequest,
    WorkflowTemplateResponse,
)
from app.shared.permissions import OrganisationRole
from app.shared.validators import sanitize_display_filename
from app.workers import WorkerDispatcher
from app.workers.contracts import WorkerOperation


class WorkflowService:
    """Tenant-scoped workflow CRUD and sequential isolated pipeline execution."""

    def __init__(
        self,
        *,
        storage: StorageProvider,
        dispatcher: WorkerDispatcher,
        settings: Settings,
    ) -> None:
        self._org_service = OrganisationService()
        self._audit = AuditService()
        self._processing = ProcessingService(
            storage=storage,
            dispatcher=dispatcher,
            settings=settings,
        )

    async def list_templates(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
    ) -> list[WorkflowTemplateResponse]:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        rows = await WorkflowRepository(session).list_for_org(organisation_id)
        return [WorkflowTemplateResponse.model_validate(r) for r in rows]

    async def create_template(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: CreateWorkflowTemplateRequest,
        ip_address: str | None = None,
    ) -> WorkflowTemplateResponse:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )
        repo = WorkflowRepository(session)
        serialized_steps = [step.model_dump() for step in payload.steps]
        row = await repo.create(
            organisation_id=payload.organisation_id,
            created_by_user_id=user_id,
            name=payload.name,
            description=payload.description.strip() if payload.description else None,
            steps=serialized_steps,
        )
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_WORKFLOW_CREATED,
            resource_type="workflow_template",
            organisation_id=payload.organisation_id,
            actor_user_id=user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"step_count": len(serialized_steps)},
        )
        await session.commit()
        await session.refresh(row)
        return WorkflowTemplateResponse.model_validate(row)

    async def delete_template(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        workflow_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> None:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )
        repo = WorkflowRepository(session)
        row = await repo.get_for_org(organisation_id=organisation_id, workflow_id=workflow_id)
        if row is None:
            raise NotFoundError("Workflow template not found.", code="WORKFLOW_NOT_FOUND")
        row.is_active = False
        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_WORKFLOW_DELETED,
            resource_type="workflow_template",
            organisation_id=organisation_id,
            actor_user_id=user_id,
            resource_id=row.id,
            ip_address=ip_address,
        )
        await session.commit()

    async def run_template(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        workflow_id: uuid.UUID,
        payload: RunWorkflowRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )
        repo = WorkflowRepository(session)
        row = await repo.get_for_org(
            organisation_id=payload.organisation_id,
            workflow_id=workflow_id,
        )
        if row is None:
            raise NotFoundError("Workflow template not found.", code="WORKFLOW_NOT_FOUND")
        if not row.steps:
            raise BadRequestError("Workflow template contains zero steps.", code="EMPTY_WORKFLOW")

        out_name = sanitize_display_filename(
            payload.output_filename or f"{row.name}_output.pdf",
            default_ext=".pdf",
        )
        pipeline_steps: list[tuple[WorkerOperation, dict[str, Any]]] = []
        total_steps = len(row.steps)
        for idx, raw_step in enumerate(row.steps, start=1):
            op_name = cast(WorkerOperation, str(raw_step["operation"]))
            step_params = dict(raw_step.get("parameters") or {})
            if idx == total_steps:
                step_params["output_filename"] = out_name
            pipeline_steps.append((op_name, step_params))

        await self._audit.record_event(
            session,
            action=AUDIT_ACTION_WORKFLOW_EXECUTED,
            resource_type="workflow_template",
            organisation_id=payload.organisation_id,
            actor_user_id=user_id,
            resource_id=row.id,
            ip_address=ip_address,
            metadata={"step_count": total_steps},
        )
        return await self._processing.execute_pdf_tool_job(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            tool_key="workflow_pipeline",
            worker_operation=pipeline_steps[0][0],
            document_ids=[payload.document_id],
            parameters={"workflow_id": str(row.id), "workflow_name": row.name, "steps": row.steps},
            ip_address=ip_address,
            pipeline_steps=pipeline_steps,
        )
