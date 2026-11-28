"""Domain constants and enumerations for the documents module."""

from enum import StrEnum


class DocumentStatus(StrEnum):
    """Lifecycle status of an uploaded document record."""

    UPLOADING = "uploading"
    VALIDATING = "validating"
    READY = "ready"
    FAILED = "failed"
    DELETED = "deleted"


class DocumentAccessAction(StrEnum):
    """Audited document interaction events."""

    UPLOADED = "uploaded"
    PREVIEWED = "previewed"
    DOWNLOADED = "downloaded"
    DELETED = "deleted"
    EXPORTED = "exported"
