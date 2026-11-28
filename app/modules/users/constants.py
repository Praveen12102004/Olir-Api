"""Users module constants."""

from enum import StrEnum


class UserStatus(StrEnum):
    """Lifecycle status values for app.users."""

    ACTIVE = "active"
    SUSPENDED = "suspended"
    DELETED = "deleted"


class PlatformRole(StrEnum):
    """Platform-level role values for app.users."""

    USER = "user"
    ADMIN = "admin"
