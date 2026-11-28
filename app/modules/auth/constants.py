"""Auth module constants."""

from enum import StrEnum


class IdentityProvider(StrEnum):
    """Supported external identity providers."""

    GOOGLE = "google"


class SessionRevocationReason(StrEnum):
    """Standardized reasons recorded when revoking a user session."""

    LOGOUT = "logout"
    USER_REVOKED = "user_revoked"
    ADMIN_REVOKED = "admin_revoked"
    ACCOUNT_SUSPENDED = "account_suspended"
    EXPIRED_ROTATION = "expired_rotation"
