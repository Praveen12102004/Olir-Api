"""HTTP endpoints for multi-step reusable PDF automation workflows."""

import uuid

from fastapi import APIRouter, Query, Request, status

from app.api.dependencies import AppSettings, DbSession, StorageDep, WorkerDispatcherDep
from app.modules.auth.dependencies import CsrfProtectedAuth, CurrentAuth, extract_safe_client_ip
from app.modules.processing.schemas import ProcessingJobDetailResponse
from app.modules.workflows.schemas import (
    CreateWorkflowTemplateRequest,
    RunWorkflowRequest,
    WorkflowTemplateResponse,
)
from app.modules.workflows.service import WorkflowService
from app.shared.responses import MessageResponse

router = APIRouter(prefix="/workflows", tags=["Workflows"])


def _build_service(
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> WorkflowService:
    return WorkflowService(storage=storage, dispatcher=dispatcher, settings=settings)


@router.get(
    "",
    response_model=list[WorkflowTemplateResponse],
    summary="List active PDF automation workflow templates in a workspace",
)
async def list_workflows(
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> list[WorkflowTemplateResponse]:
    return await _build_service(settings, storage, dispatcher).list_templates(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
    )


@router.post(
    "",
    response_model=WorkflowTemplateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a multi-step PDF workflow template",
)
async def create_workflow(
    request: Request,
    payload: CreateWorkflowTemplateRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> WorkflowTemplateResponse:
    return await _build_service(settings, storage, dispatcher).create_template(
        db_session,
        user_id=auth.user.id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.post(
    "/{workflow_id}/run",
    response_model=ProcessingJobDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run a multi-step workflow sequentially via isolated workers",
)
async def run_workflow(
    workflow_id: uuid.UUID,
    request: Request,
    payload: RunWorkflowRequest,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
) -> ProcessingJobDetailResponse:
    return await _build_service(settings, storage, dispatcher).run_template(
        db_session,
        user_id=auth.user.id,
        workflow_id=workflow_id,
        payload=payload,
        ip_address=extract_safe_client_ip(request),
    )


@router.delete(
    "/{workflow_id}",
    response_model=MessageResponse,
    summary="Archive a workspace workflow template",
)
async def delete_workflow(
    workflow_id: uuid.UUID,
    request: Request,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    storage: StorageDep,
    dispatcher: WorkerDispatcherDep,
    organisation_id: uuid.UUID = Query(...),
) -> MessageResponse:
    await _build_service(settings, storage, dispatcher).delete_template(
        db_session,
        user_id=auth.user.id,
        organisation_id=organisation_id,
        workflow_id=workflow_id,
        ip_address=extract_safe_client_ip(request),
    )
    return MessageResponse(message="Workflow archived.")
