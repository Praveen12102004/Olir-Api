"""Typed SQLAlchemy 2.x persistence repository for the processing module."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.modules.processing.models import (
    ProcessingError,
    ProcessingJob,
    ProcessingJobEvent,
    ProcessingOutput,
)


class ProcessingRepository:
    """Scoped persistence for jobs, transition events, outputs, and errors."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_job(
        self,
        *,
        job_id: uuid.UUID,
        organisation_id: uuid.UUID,
        created_by_user_id: uuid.UUID,
        tool_key: str,
        execution_mode: str,
        status: str,
        progress_percent: int,
        input_summary: dict[str, Any],
        parameters: dict[str, Any],
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
        expires_at: datetime | None = None,
        result_summary: dict[str, Any] | None = None,
    ) -> ProcessingJob:
        job = ProcessingJob(
            id=job_id,
            organisation_id=organisation_id,
            created_by_user_id=created_by_user_id,
            tool_key=tool_key,
            execution_mode=execution_mode,
            status=status,
            progress_percent=progress_percent,
            input_summary=input_summary,
            parameters=parameters,
            result_summary=result_summary or {},
            started_at=started_at,
            completed_at=completed_at,
            expires_at=expires_at,
        )
        self._session.add(job)
        await self._session.flush()
        return job

    async def append_event(
        self,
        *,
        job_id: uuid.UUID,
        organisation_id: uuid.UUID,
        status: str,
        progress_percent: int,
        message: str,
    ) -> ProcessingJobEvent:
        ev = ProcessingJobEvent(
            job_id=job_id,
            organisation_id=organisation_id,
            status=status,
            progress_percent=progress_percent,
            message=message[:500],
        )
        self._session.add(ev)
        await self._session.flush()
        return ev

    async def add_output(
        self,
        *,
        output_id: uuid.UUID,
        job_id: uuid.UUID,
        organisation_id: uuid.UUID,
        output_index: int,
        filename: str,
        mime_type: str,
        storage_provider: str,
        storage_key: str,
        byte_size: int,
        sha256_checksum: str,
        page_count: int | None,
        verified: bool,
    ) -> ProcessingOutput:
        out = ProcessingOutput(
            id=output_id,
            job_id=job_id,
            organisation_id=organisation_id,
            output_index=output_index,
            filename=filename,
            mime_type=mime_type,
            storage_provider=storage_provider,
            storage_key=storage_key,
            byte_size=byte_size,
            sha256_checksum=sha256_checksum,
            page_count=page_count,
            verified=verified,
        )
        self._session.add(out)
        await self._session.flush()
        return out

    async def add_error(
        self,
        *,
        job_id: uuid.UUID,
        organisation_id: uuid.UUID,
        error_code: str,
        safe_message: str,
        retryable: bool = False,
        details: dict[str, Any] | None = None,
    ) -> ProcessingError:
        err = ProcessingError(
            job_id=job_id,
            organisation_id=organisation_id,
            error_code=error_code,
            safe_message=safe_message[:1000],
            retryable=retryable,
            details=details or {},
        )
        self._session.add(err)
        await self._session.flush()
        return err

    async def get_job_for_org(
        self,
        *,
        organisation_id: uuid.UUID,
        job_id: uuid.UUID,
    ) -> ProcessingJob | None:
        stmt = (
            select(ProcessingJob)
            .where(
                ProcessingJob.id == job_id,
                ProcessingJob.organisation_id == organisation_id,
            )
            .options(
                selectinload(ProcessingJob.events),
                selectinload(ProcessingJob.outputs),
                selectinload(ProcessingJob.errors),
            )
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def list_jobs_for_org(
        self,
        *,
        organisation_id: uuid.UUID,
        status: str | None = None,
        tool_key: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[ProcessingJob], int]:
        filters = [ProcessingJob.organisation_id == organisation_id]
        if status:
            filters.append(ProcessingJob.status == status)
        if tool_key:
            filters.append(ProcessingJob.tool_key == tool_key)

        total = int(
            (
                await self._session.execute(select(func.count(ProcessingJob.id)).where(*filters))
            ).scalar_one()
        )
        stmt = (
            select(ProcessingJob)
            .where(*filters)
            .options(selectinload(ProcessingJob.outputs))
            .order_by(ProcessingJob.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return rows, total

    async def get_output_for_org(
        self,
        *,
        organisation_id: uuid.UUID,
        output_id: uuid.UUID,
    ) -> ProcessingOutput | None:
        stmt = select(ProcessingOutput).where(
            ProcessingOutput.id == output_id,
            ProcessingOutput.organisation_id == organisation_id,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()
