"""Domain enumerations and state constants for processing jobs."""

from enum import StrEnum


class JobExecutionMode(StrEnum):
    """Where document processing ran."""

    BROWSER = "browser"
    CLOUD = "cloud"


class ProcessingJobStatus(StrEnum):
    """Canonical 8-state processing lifecycle model."""

    QUEUED = "queued"
    VALIDATING = "validating"
    PROCESSING = "processing"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


CANCELLABLE_JOB_STATUSES: frozenset[str] = frozenset(
    {
        ProcessingJobStatus.QUEUED.value,
        ProcessingJobStatus.VALIDATING.value,
        ProcessingJobStatus.PROCESSING.value,
    }
)
