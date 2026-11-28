"""Service layer for Hybrid Processing Routing, job execution, history, and downloads."""

import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.constants import (
    API_V1_PREFIX,
    BROWSER_MAX_BYTES,
    BROWSER_MAX_MERGE_FILES,
    BROWSER_MAX_PAGES,
)
from app.core.exceptions import (
    AppError,
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    PayloadTooLargeError,
    ServiceUnavailableError,
    UnprocessableDocumentError,
)
from app.core.security import (
    DownloadTokenPayload,
    sign_download_token,
    verify_download_token,
)
from app.engines.pdf import (
    CAPABILITY_REGISTRY,
    PDFVerificationService,
    evaluate_processing_route,
    get_tool_capability,
)
from app.integrations.storage import StorageProvider
from app.modules.audit.constants import (
    AUDIT_ACTION_PROCESSING_CANCELLED,
    AUDIT_ACTION_PROCESSING_COMPLETED,
    AUDIT_ACTION_PROCESSING_FAILED,
)
from app.modules.audit.service import AuditService
from app.modules.documents.service import DocumentService
from app.modules.organisations.service import OrganisationService
from app.modules.processing.constants import (
    CANCELLABLE_JOB_STATUSES,
    JobExecutionMode,
    ProcessingJobStatus,
)
from app.modules.processing.models import (
    ProcessingError,
    ProcessingJob,
    ProcessingJobEvent,
    ProcessingOutput,
)
from app.modules.processing.repository import ProcessingRepository
from app.modules.processing.schemas import (
    CapabilityItemResponse,
    CapabilityListResponse,
    DownloadTokenResponse,
    ProcessingErrorResponse,
    ProcessingJobDetailResponse,
    ProcessingJobEventResponse,
    ProcessingJobSummaryResponse,
    ProcessingOutputResponse,
    RecordBrowserJobRequest,
    RouteDecisionRequest,
    RouteDecisionResponse,
)
from app.shared.pagination import PaginatedResponse, PaginationParams
from app.shared.permissions import OrganisationRole
from app.shared.utilities.datetime_utils import utc_now
from app.shared.validators import sanitize_display_filename
from app.workers import WorkerDispatcher, WorkerTaskRequest
from app.workers.contracts import WorkerOperation, WorkerTaskResult

_SLUG_ARTIFACT_RE = re.compile(r"[^A-Za-z0-9._-]+")


_MIME_TO_DEFAULT_EXT: dict[str, str] = {
    "application/pdf": ".pdf",
    "application/zip": ".zip",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "text/html": ".html",
    "text/markdown": ".md",
    "text/csv": ".csv",
    "application/json": ".json",
    "image/png": ".png",
    "image/jpeg": ".jpg",
}


def _safe_artifact_slug(filename: str) -> str:
    cleaned = _SLUG_ARTIFACT_RE.sub("_", filename).strip("._")
    if "." in cleaned:
        stem, dot_ext = cleaned.rsplit(".", 1)
        return f"{stem[:36]}.{dot_ext[:12]}" if stem else f"output.{dot_ext[:12]}"
    return cleaned[:48] or "output.pdf"


def _to_job_summary_dto(job: ProcessingJob) -> ProcessingJobSummaryResponse:
    return ProcessingJobSummaryResponse(
        id=job.id,
        organisation_id=job.organisation_id,
        created_by_user_id=job.created_by_user_id,
        tool_key=job.tool_key,
        execution_mode=job.execution_mode,
        status=job.status,
        progress_percent=job.progress_percent,
        input_summary=dict(job.input_summary),
        parameters=dict(job.parameters),
        result_summary=dict(job.result_summary),
        output_count=len(job.outputs),
        started_at=job.started_at,
        completed_at=job.completed_at,
        expires_at=job.expires_at,
        created_at=job.created_at,
        updated_at=job.updated_at,
    )


def _to_event_dto(ev: ProcessingJobEvent) -> ProcessingJobEventResponse:
    return ProcessingJobEventResponse(
        id=ev.id,
        status=ev.status,
        progress_percent=ev.progress_percent,
        message=ev.message,
        created_at=ev.created_at,
    )


def _to_output_dto(out: ProcessingOutput) -> ProcessingOutputResponse:
    return ProcessingOutputResponse(
        id=out.id,
        output_index=out.output_index,
        filename=out.filename,
        mime_type=out.mime_type,
        byte_size=out.byte_size,
        sha256_checksum=out.sha256_checksum,
        page_count=out.page_count,
        verified=out.verified,
        created_at=out.created_at,
    )


def _to_error_dto(err: ProcessingError) -> ProcessingErrorResponse:
    return ProcessingErrorResponse(
        id=err.id,
        error_code=err.error_code,
        safe_message=err.safe_message,
        retryable=err.retryable,
        details=dict(err.details),
        created_at=err.created_at,
    )


def _to_job_detail_dto(job: ProcessingJob) -> ProcessingJobDetailResponse:
    summary = _to_job_summary_dto(job)
    return ProcessingJobDetailResponse(
        **summary.model_dump(),
        events=[_to_event_dto(ev) for ev in job.events],
        outputs=[_to_output_dto(out) for out in job.outputs],
        errors=[_to_error_dto(err) for err in job.errors],
    )


class ProcessingRouterService:
    """Stateless wrapper exposing Hybrid Processing Router rules and capabilities."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def decide_route(self, payload: RouteDecisionRequest) -> RouteDecisionResponse:
        decision = evaluate_processing_route(
            operation=payload.operation,
            total_bytes=payload.total_bytes,
            page_count=payload.page_count,
            file_count=payload.file_count,
            is_encrypted=payload.is_encrypted,
            device_memory_gb=payload.device_memory_gb,
            privacy_mode=payload.privacy_mode,
            max_upload_bytes=self._settings.max_upload_bytes,
            max_pdf_pages=self._settings.max_pdf_pages,
        )
        return RouteDecisionResponse(
            operation=decision.operation,
            selected_engine=decision.selected_engine,
            browser_eligible=decision.browser_eligible,
            cloud_eligible=decision.cloud_eligible,
            reason=decision.reason,
            fallback_engine=decision.fallback_engine,
            limits=decision.limits,
        )

    def list_capabilities(self) -> CapabilityListResponse:
        return CapabilityListResponse(
            capabilities=[
                CapabilityItemResponse(
                    tool_key=spec.tool_key,
                    family=spec.family,
                    label=spec.label,
                    description=spec.description,
                    status=spec.status,
                    browser_supported=spec.browser_supported,
                    cloud_supported=spec.cloud_supported,
                    min_files=spec.min_files,
                    max_files=spec.max_files,
                )
                for spec in CAPABILITY_REGISTRY
            ],
            limits={
                "max_upload_bytes": self._settings.max_upload_bytes,
                "max_pdf_pages": self._settings.max_pdf_pages,
                "max_merge_files": self._settings.max_merge_files,
                "browser_max_bytes": BROWSER_MAX_BYTES,
                "browser_max_pages": BROWSER_MAX_PAGES,
                "browser_max_merge_files": BROWSER_MAX_MERGE_FILES,
                "processing_timeout_seconds": self._settings.processing_timeout_seconds,
            },
        )


class ProcessingService:
    """Orchestrates the 8-state job lifecycle, isolated execution, outputs, and downloads."""

    def __init__(
        self,
        *,
        storage: StorageProvider,
        dispatcher: WorkerDispatcher,
        settings: Settings,
    ) -> None:
        self._storage = storage
        self._dispatcher = dispatcher
        self._settings = settings
        self._org_service = OrganisationService()
        self._doc_service = DocumentService(
            storage=storage,
            dispatcher=dispatcher,
            settings=settings,
        )
        self._audit_service = AuditService()

    async def execute_pdf_tool_job(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        tool_key: str,
        worker_operation: WorkerOperation,
        document_ids: list[uuid.UUID],
        parameters: dict[str, Any],
        ip_address: str | None = None,
        allow_encrypted_input: bool = False,
        require_artifacts: bool = True,
        pipeline_steps: list[tuple[WorkerOperation, dict[str, Any]]] | None = None,
    ) -> ProcessingJobDetailResponse:
        """Run a full tracked job: queued -> validating -> processing -> verifying -> completed."""
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )

        get_tool_capability(tool_key)
        if not document_ids:
            raise BadRequestError("At least one source document is required.", code="NO_INPUT_DOCS")

        doc_refs = [
            await self._doc_service.get_verified_document_ref(
                session,
                user_id=user_id,
                organisation_id=organisation_id,
                document_id=doc_id,
                minimum_role=OrganisationRole.MEMBER,
            )
            for doc_id in document_ids
        ]

        job_id = uuid.uuid4()
        now = utc_now()
        repo = ProcessingRepository(session)
        job = await repo.create_job(
            job_id=job_id,
            organisation_id=organisation_id,
            created_by_user_id=user_id,
            tool_key=tool_key,
            execution_mode=JobExecutionMode.CLOUD.value,
            status=ProcessingJobStatus.QUEUED.value,
            progress_percent=5,
            input_summary={
                "document_ids": [str(ref.document_id) for ref in doc_refs],
                "file_count": len(doc_refs),
                "total_bytes": sum(ref.byte_size for ref in doc_refs),
                "total_pages": sum(ref.page_count for ref in doc_refs),
            },
            parameters=parameters,
            started_at=now,
        )
        await repo.append_event(
            job_id=job.id,
            organisation_id=organisation_id,
            status=ProcessingJobStatus.QUEUED.value,
            progress_percent=5,
            message="Processing job queued.",
        )

        stored_output_keys: list[str] = []
        try:
            # Stage 2: Validating
            job.status = ProcessingJobStatus.VALIDATING.value
            job.progress_percent = 20
            await repo.append_event(
                job_id=job.id,
                organisation_id=organisation_id,
                status=ProcessingJobStatus.VALIDATING.value,
                progress_percent=20,
                message="Validating input documents and permissions.",
            )

            if not allow_encrypted_input:
                for ref in doc_refs:
                    if ref.is_encrypted:
                        raise UnprocessableDocumentError(
                            f"'{ref.original_filename}' is password-protected and must be "
                            "unlocked first.",
                            code="PDF_ENCRYPTED_UNSUPPORTED",
                        )

            input_blobs = [await self._storage.get_bytes(ref.storage_key) for ref in doc_refs]

            # Stage 3: Processing inside isolated worker subprocess
            job.status = ProcessingJobStatus.PROCESSING.value
            job.progress_percent = 50
            await repo.append_event(
                job_id=job.id,
                organisation_id=organisation_id,
                status=ProcessingJobStatus.PROCESSING.value,
                progress_percent=50,
                message="Executing PDF task inside isolated worker.",
            )

            steps_to_run: list[tuple[WorkerOperation, dict[str, Any]]] = (
                pipeline_steps if pipeline_steps else [(worker_operation, parameters)]
            )
            current_blobs = input_blobs
            last_operation: WorkerOperation = worker_operation
            last_params: dict[str, Any] = parameters
            worker_res: WorkerTaskResult | None = None
            total_duration_ms = 0

            for step_idx, (step_op, step_params) in enumerate(steps_to_run, start=1):
                last_operation = step_op
                last_params = step_params
                worker_res = await self._dispatcher.run_task(
                    WorkerTaskRequest(
                        operation=step_op,
                        input_blobs=current_blobs,
                        parameters=step_params,
                        max_upload_bytes=self._settings.max_upload_bytes,
                        max_pdf_pages=self._settings.max_pdf_pages,
                        max_merge_files=self._settings.max_merge_files,
                        timeout_seconds=self._settings.processing_timeout_seconds,
                    )
                )
                total_duration_ms += worker_res.duration_ms
                if worker_res.status != "ok" or (require_artifacts and not worker_res.artifacts):
                    code = worker_res.error_code or "PROCESSING_FAILED"
                    message = worker_res.error_message or "PDF processing operation failed."
                    if worker_res.error_status_code == 400:
                        raise BadRequestError(message, code=code)
                    if worker_res.error_status_code == 413:
                        raise PayloadTooLargeError(message, code=code)
                    if worker_res.error_status_code == 503:
                        raise ServiceUnavailableError(message, code=code)
                    raise UnprocessableDocumentError(message, code=code)
                if step_idx < len(steps_to_run) and worker_res.artifacts:
                    current_blobs = [worker_res.artifacts[0].data]

            if worker_res is None:
                raise UnprocessableDocumentError(
                    "Pipeline contained zero executable worker steps.",
                    code="EMPTY_PIPELINE",
                )

            # Stage 4: Verifying output artifacts
            job.status = ProcessingJobStatus.VERIFYING.value
            job.progress_percent = 80
            await repo.append_event(
                job_id=job.id,
                organisation_id=organisation_id,
                status=ProcessingJobStatus.VERIFYING.value,
                progress_percent=80,
                message="Verifying output PDF integrity and persisting artifacts.",
            )

            for idx, artifact in enumerate(worker_res.artifacts):
                if artifact.mime_type == "application/pdf":
                    PDFVerificationService.verify_pdf_bytes(
                        artifact.data,
                        expected_encrypted=(last_operation == "protect_pdf"),
                        password=(
                            str(last_params.get("user_password"))
                            if last_operation == "protect_pdf" and last_params.get("user_password")
                            else None
                        ),
                    )

                out_id = uuid.uuid4()
                ext = _MIME_TO_DEFAULT_EXT.get(artifact.mime_type, ".pdf")
                display_name = sanitize_display_filename(artifact.filename, default_ext=ext)
                out_key = (
                    f"org/{organisation_id}/jobs/{job.id}/outputs/{out_id}/"
                    f"{_safe_artifact_slug(display_name)}"
                )
                stored_ref = await self._storage.put_bytes(
                    out_key,
                    artifact.data,
                    content_type=artifact.mime_type,
                )
                stored_output_keys.append(out_key)

                await repo.add_output(
                    output_id=out_id,
                    job_id=job.id,
                    organisation_id=organisation_id,
                    output_index=idx,
                    filename=display_name,
                    mime_type=artifact.mime_type,
                    storage_provider=stored_ref.provider,
                    storage_key=stored_ref.key,
                    byte_size=stored_ref.byte_size,
                    sha256_checksum=artifact.sha256_checksum,
                    page_count=artifact.page_count,
                    verified=True,
                )

            completed_at = utc_now()
            job.status = ProcessingJobStatus.COMPLETED.value
            job.progress_percent = 100
            job.completed_at = completed_at
            job.expires_at = completed_at + timedelta(seconds=self._settings.job_retention_seconds)
            job.result_summary = {
                "duration_ms": total_duration_ms,
                "output_count": len(worker_res.artifacts),
                "total_output_bytes": sum(len(a.data) for a in worker_res.artifacts),
                **({"details": worker_res.inspection} if worker_res.inspection else {}),
            }
            await repo.append_event(
                job_id=job.id,
                organisation_id=organisation_id,
                status=ProcessingJobStatus.COMPLETED.value,
                progress_percent=100,
                message="Processing completed and verified.",
            )
            await self._audit_service.record_event(
                session,
                action=AUDIT_ACTION_PROCESSING_COMPLETED,
                resource_type="processing_job",
                organisation_id=organisation_id,
                actor_user_id=user_id,
                resource_id=job.id,
                ip_address=ip_address,
                metadata={"tool_key": tool_key, "output_count": len(worker_res.artifacts)},
            )
            await session.commit()

        except AppError as exc:
            for key in stored_output_keys:
                await self._storage.delete_object(key)
            job.status = ProcessingJobStatus.FAILED.value
            job.completed_at = utc_now()
            job.result_summary = {"error_code": exc.error_code}
            await repo.append_event(
                job_id=job.id,
                organisation_id=organisation_id,
                status=ProcessingJobStatus.FAILED.value,
                progress_percent=job.progress_percent,
                message=exc.message,
            )
            await repo.add_error(
                job_id=job.id,
                organisation_id=organisation_id,
                error_code=exc.error_code,
                safe_message=exc.message,
                retryable=exc.status_code >= 500,
            )
            await self._audit_service.record_event(
                session,
                action=AUDIT_ACTION_PROCESSING_FAILED,
                resource_type="processing_job",
                organisation_id=organisation_id,
                actor_user_id=user_id,
                resource_id=job.id,
                ip_address=ip_address,
                metadata={"tool_key": tool_key, "error_code": exc.error_code},
            )
            await session.commit()
            raise

        except Exception:
            for key in stored_output_keys:
                await self._storage.delete_object(key)
            await session.rollback()
            raise

        loaded = await repo.get_job_for_org(organisation_id=organisation_id, job_id=job.id)
        if loaded is None:
            raise NotFoundError("Processing job could not be loaded.", code="JOB_NOT_FOUND")
        return _to_job_detail_dto(loaded)

    async def record_browser_job(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: RecordBrowserJobRequest,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        """Persist non-sensitive execution history for client-side browser PDF operations."""
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=payload.organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )
        get_tool_capability(payload.tool_key)

        now = utc_now()
        job_id = uuid.uuid4()
        repo = ProcessingRepository(session)
        job = await repo.create_job(
            job_id=job_id,
            organisation_id=payload.organisation_id,
            created_by_user_id=user_id,
            tool_key=payload.tool_key,
            execution_mode=JobExecutionMode.BROWSER.value,
            status=payload.status,
            progress_percent=100 if payload.status == "completed" else 0,
            input_summary={
                "document_ids": [str(item) for item in payload.input_document_ids],
                "file_count": len(payload.input_document_ids),
            },
            parameters=payload.parameters,
            result_summary={
                "duration_ms": payload.duration_ms,
                "output_page_count": payload.output_page_count,
                "output_byte_size": payload.output_byte_size,
            },
            started_at=now,
            completed_at=now,
        )
        await repo.append_event(
            job_id=job.id,
            organisation_id=payload.organisation_id,
            status=payload.status,
            progress_percent=100 if payload.status == "completed" else 0,
            message=(
                "Executed locally in browser sandbox via pdf-lib."
                if payload.status == "completed"
                else (payload.error_message or "Browser execution failed.")
            ),
        )
        if payload.status == "failed":
            await repo.add_error(
                job_id=job.id,
                organisation_id=payload.organisation_id,
                error_code="BROWSER_EXECUTION_FAILED",
                safe_message=payload.error_message or "Browser PDF processing failed.",
            )
        await self._audit_service.record_event(
            session,
            action=(
                AUDIT_ACTION_PROCESSING_COMPLETED
                if payload.status == "completed"
                else AUDIT_ACTION_PROCESSING_FAILED
            ),
            resource_type="processing_job",
            organisation_id=payload.organisation_id,
            actor_user_id=user_id,
            resource_id=job.id,
            ip_address=ip_address,
            metadata={"tool_key": payload.tool_key, "execution_mode": "browser"},
        )
        await session.commit()

        loaded = await repo.get_job_for_org(
            organisation_id=payload.organisation_id,
            job_id=job.id,
        )
        if loaded is None:
            raise NotFoundError("Processing job could not be loaded.", code="JOB_NOT_FOUND")
        return _to_job_detail_dto(loaded)

    async def list_jobs(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        status_filter: str | None = None,
        tool_key: str | None = None,
        pagination: PaginationParams | None = None,
    ) -> PaginatedResponse[ProcessingJobSummaryResponse]:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        params = pagination or PaginationParams()
        repo = ProcessingRepository(session)
        jobs, total = await repo.list_jobs_for_org(
            organisation_id=organisation_id,
            status=status_filter,
            tool_key=tool_key,
            limit=params.limit,
            offset=params.offset,
        )
        return PaginatedResponse(
            items=[_to_job_summary_dto(j) for j in jobs],
            total=total,
            limit=params.limit,
            offset=params.offset,
        )

    async def get_job_detail(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        job_id: uuid.UUID,
    ) -> ProcessingJobDetailResponse:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        repo = ProcessingRepository(session)
        job = await repo.get_job_for_org(organisation_id=organisation_id, job_id=job_id)
        if job is None:
            raise NotFoundError("Processing job not found.", code="JOB_NOT_FOUND")
        return _to_job_detail_dto(job)

    async def cancel_job(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        job_id: uuid.UUID,
        ip_address: str | None = None,
    ) -> ProcessingJobDetailResponse:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.MEMBER,
        )
        repo = ProcessingRepository(session)
        job = await repo.get_job_for_org(organisation_id=organisation_id, job_id=job_id)
        if job is None:
            raise NotFoundError("Processing job not found.", code="JOB_NOT_FOUND")
        if job.status not in CANCELLABLE_JOB_STATUSES:
            raise ConflictError(
                f"Job in status '{job.status}' cannot be cancelled.",
                code="JOB_NOT_CANCELLABLE",
            )
        now = utc_now()
        job.status = ProcessingJobStatus.CANCELLED.value
        job.completed_at = now
        await repo.append_event(
            job_id=job.id,
            organisation_id=organisation_id,
            status=ProcessingJobStatus.CANCELLED.value,
            progress_percent=job.progress_percent,
            message="Job cancelled by workspace member.",
        )
        await self._audit_service.record_event(
            session,
            action=AUDIT_ACTION_PROCESSING_CANCELLED,
            resource_type="processing_job",
            organisation_id=organisation_id,
            actor_user_id=user_id,
            resource_id=job.id,
            ip_address=ip_address,
        )
        await session.commit()
        loaded = await repo.get_job_for_org(organisation_id=organisation_id, job_id=job.id)
        if loaded is None:
            raise NotFoundError("Processing job could not be loaded.", code="JOB_NOT_FOUND")
        return _to_job_detail_dto(loaded)

    async def read_output_bytes(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        output_id: uuid.UUID,
    ) -> tuple[bytes, str, str]:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        repo = ProcessingRepository(session)
        output = await repo.get_output_for_org(organisation_id=organisation_id, output_id=output_id)
        if output is None:
            raise NotFoundError("Generated output file was not found.", code="OUTPUT_NOT_FOUND")
        data = await self._storage.get_bytes(output.storage_key)
        return data, output.filename, output.mime_type

    async def create_download_token(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        output_id: uuid.UUID,
    ) -> DownloadTokenResponse:
        await self._org_service.require_membership(
            session,
            user_id=user_id,
            organisation_id=organisation_id,
            minimum_role=OrganisationRole.VIEWER,
        )
        repo = ProcessingRepository(session)
        output = await repo.get_output_for_org(organisation_id=organisation_id, output_id=output_id)
        if output is None:
            raise NotFoundError("Generated output file was not found.", code="OUTPUT_NOT_FOUND")

        now_epoch = int(time.time())
        exp_epoch = now_epoch + self._settings.download_token_ttl_seconds
        token = sign_download_token(
            DownloadTokenPayload(
                output_id=str(output.id),
                organisation_id=str(organisation_id),
                user_id=str(user_id),
                issued_at=now_epoch,
                expires_at=exp_epoch,
            ),
            self._settings.get_download_signing_secret(),
        )
        return DownloadTokenResponse(
            output_id=output.id,
            download_url=f"{API_V1_PREFIX}/processing/downloads/{token}",
            expires_at=datetime.fromtimestamp(exp_epoch, tz=UTC),
        )

    async def resolve_signed_download(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        token: str,
    ) -> tuple[bytes, str, str]:
        payload = verify_download_token(token, self._settings.get_download_signing_secret())
        if payload is None:
            raise ForbiddenError(
                "Download token is invalid or has expired.",
                code="DOWNLOAD_TOKEN_INVALID",
            )
        if payload.user_id != str(user_id):
            raise ForbiddenError(
                "Download token does not belong to current user.",
                code="DOWNLOAD_TOKEN_MISMATCH",
            )
        try:
            org_uuid = uuid.UUID(payload.organisation_id)
            out_uuid = uuid.UUID(payload.output_id)
        except ValueError as exc:
            raise ForbiddenError(
                "Malformed download grant.", code="DOWNLOAD_TOKEN_INVALID"
            ) from exc

        return await self.read_output_bytes(
            session,
            user_id=user_id,
            organisation_id=org_uuid,
            output_id=out_uuid,
        )
