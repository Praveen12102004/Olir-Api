"""FastAPI authentication, session validation, and CSRF verification dependencies."""

import ipaddress
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, Request

from app.api.dependencies import AppSettings, DbSession
from app.core.constants import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    SESSION_IDLE_TTL_SECONDS,
    SESSION_MAX_TTL_SECONDS,
    SESSION_REFRESH_THRESHOLD_SECONDS,
)
from app.core.exceptions import ForbiddenError, UnauthorizedError
from app.core.security import compute_csrf_token, hash_session_token, verify_csrf_token
from app.integrations.google.client import GoogleOIDCProvider
from app.modules.auth.constants import SessionRevocationReason
from app.modules.auth.models import UserSession
from app.modules.auth.repository import AuthRepository
from app.modules.users.constants import PlatformRole, UserStatus
from app.modules.users.schemas import UserPublicResponse
from app.modules.users.service import UserService
from app.shared.utilities.datetime_utils import utc_now

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified server-side authentication context for the current request."""

    user: UserPublicResponse
    session: UserSession
    csrf_token: str


def extract_safe_client_ip(request: Request) -> str | None:
    """Parse client IP into canonical IPv4/IPv6 string suitable for PostgreSQL INET."""
    if request.client is None or not request.client.host:
        return None
    try:
        return str(ipaddress.ip_address(request.client.host))
    except ValueError:
        return None


def get_google_oidc_client(request: Request) -> GoogleOIDCProvider:
    """Retrieve Google OIDC provider bound to application state."""
    client: GoogleOIDCProvider = request.app.state.google_oidc_client
    return client


async def get_current_auth_context(
    request: Request,
    db_session: DbSession,
    settings: AppSettings,
) -> AuthContext:
    """Validate HttpOnly session cookie against PostgreSQL and enforce user status."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise UnauthorizedError("Authentication is required.", code="AUTH_REQUIRED")

    token_hash = hash_session_token(
        raw_token,
        settings.session_hmac_secret.get_secret_value(),
    )
    now = utc_now()
    auth_repo = AuthRepository(db_session)
    session_row = await auth_repo.get_active_session_by_token_hash(token_hash, now=now)
    if session_row is None:
        raise UnauthorizedError(
            "Your session is invalid or has expired. Please sign in again.",
            code="AUTH_SESSION_EXPIRED",
        )

    user_service = UserService()
    user = await user_service.get_user_by_id(db_session, session_row.user_id)
    if user is None or user.status != UserStatus.ACTIVE.value:
        await auth_repo.revoke_all_user_sessions(
            user_id=session_row.user_id,
            revoked_at=now,
            reason=SessionRevocationReason.ACCOUNT_SUSPENDED.value,
        )
        await db_session.commit()
        raise ForbiddenError(
            "This account is disabled or suspended.",
            code="AUTH_ACCOUNT_DISABLED",
        )

    if (now - session_row.last_seen_at).total_seconds() >= SESSION_REFRESH_THRESHOLD_SECONDS:
        max_expires_at = session_row.created_at + timedelta(seconds=SESSION_MAX_TTL_SECONDS)
        candidate_expires_at = now + timedelta(seconds=SESSION_IDLE_TTL_SECONDS)
        new_expires_at = min(candidate_expires_at, max_expires_at)
        await auth_repo.refresh_session_activity(
            session_row.id,
            last_seen_at=now,
            expires_at=new_expires_at,
        )
        await db_session.commit()
        session_row.last_seen_at = now
        session_row.expires_at = new_expires_at

    csrf_token = compute_csrf_token(
        str(session_row.id),
        str(user.id),
        settings.csrf_hmac_secret.get_secret_value(),
    )
    return AuthContext(user=user, session=session_row, csrf_token=csrf_token)


async def require_csrf_protection(
    request: Request,
    auth: Annotated[AuthContext, Depends(get_current_auth_context)],
    settings: AppSettings,
) -> AuthContext:
    """Validate session-bound X-CSRF-Token and Origin on state-changing requests."""
    if request.method in _MUTATING_METHODS:
        origin = request.headers.get("origin")
        if origin is not None and origin.rstrip("/") not in settings.allowed_origins:
            raise ForbiddenError("Origin is not permitted.", code="CSRF_ORIGIN_MISMATCH")

        provided_csrf = request.headers.get(CSRF_HEADER_NAME)
        if not verify_csrf_token(
            provided_token=provided_csrf,
            session_id=str(auth.session.id),
            user_id=str(auth.user.id),
            secret=settings.csrf_hmac_secret.get_secret_value(),
        ):
            raise ForbiddenError(
                "Missing or invalid CSRF protection token.",
                code="CSRF_TOKEN_INVALID",
            )
    return auth


async def require_admin_auth(
    auth: Annotated[AuthContext, Depends(get_current_auth_context)],
) -> AuthContext:
    """Require an authenticated platform administrator."""
    if auth.user.platform_role != PlatformRole.ADMIN.value:
        raise ForbiddenError(
            "Platform administrator privileges are required.",
            code="ADMIN_ROLE_REQUIRED",
        )
    return auth


async def require_admin_csrf_auth(
    auth: Annotated[AuthContext, Depends(require_csrf_protection)],
) -> AuthContext:
    """Require an authenticated platform administrator with verified CSRF protection."""
    if auth.user.platform_role != PlatformRole.ADMIN.value:
        raise ForbiddenError(
            "Platform administrator privileges are required.",
            code="ADMIN_ROLE_REQUIRED",
        )
    return auth


CurrentAuth = Annotated[AuthContext, Depends(get_current_auth_context)]
CsrfProtectedAuth = Annotated[AuthContext, Depends(require_csrf_protection)]
AdminCurrentAuth = Annotated[AuthContext, Depends(require_admin_auth)]
AdminCsrfAuth = Annotated[AuthContext, Depends(require_admin_csrf_auth)]
GoogleClientDep = Annotated[GoogleOIDCProvider, Depends(get_google_oidc_client)]
