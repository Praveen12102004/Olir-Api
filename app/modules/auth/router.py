"""HTTP endpoints for Google OIDC authentication, /auth/me, logout, and sessions."""

import uuid
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Body, Query, Request, Response, status
from fastapi.responses import RedirectResponse

from app.api.dependencies import AppSettings, DbSession
from app.core.config import Settings
from app.core.constants import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    OAUTH_TX_COOKIE_NAME,
    OAUTH_TX_TTL_SECONDS,
    SESSION_COOKIE_NAME,
    SESSION_IDLE_TTL_SECONDS,
)
from app.core.exceptions import AppError
from app.modules.auth.dependencies import (
    CsrfProtectedAuth,
    CurrentAuth,
    GoogleClientDep,
    extract_safe_client_ip,
)
from app.modules.auth.schemas import (
    AuthMeResponse,
    GoogleAuthInitRequest,
    GoogleAuthInitResponse,
    PasswordLoginRequest,
    SessionListResponse,
)
from app.modules.auth.service import AuthService
from app.shared.responses import MessageResponse

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _build_auth_service(
    request: Request,
    settings: AppSettings,
    google_client: GoogleClientDep,
) -> AuthService:
    session_factory = request.app.state.db_manager.session_factory
    return AuthService(
        settings=settings,
        google_client=google_client,
        session_factory=session_factory,
    )


def _cookie_policy(settings: Settings) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "path": "/",
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
    }
    if settings.cookie_domain:
        policy["domain"] = settings.cookie_domain
    return policy


def _set_auth_cookies(
    response: Response,
    *,
    settings: Settings,
    raw_session_token: str,
    csrf_token: str,
) -> None:
    policy = _cookie_policy(settings)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_session_token,
        max_age=SESSION_IDLE_TTL_SECONDS,
        httponly=True,
        **policy,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=SESSION_IDLE_TTL_SECONDS,
        httponly=False,
        **policy,
    )


def _clear_auth_cookies(response: Response, *, settings: Settings) -> None:
    policy = _cookie_policy(settings)
    response.delete_cookie(key=SESSION_COOKIE_NAME, httponly=True, **policy)
    response.delete_cookie(key=CSRF_COOKIE_NAME, httponly=False, **policy)


@router.post(
    "/login",
    response_model=AuthMeResponse,
    status_code=status.HTTP_200_OK,
    summary="Sign in with local username and password",
)
async def login_with_password(
    payload: PasswordLoginRequest,
    request: Request,
    response: Response,
    db_session: DbSession,
    settings: AppSettings,
    google_client: GoogleClientDep,
) -> AuthMeResponse:
    """Authenticate local credentials and issue HttpOnly session + CSRF cookies."""
    service = _build_auth_service(request, settings, google_client)
    raw_token, csrf_token, me = await service.login_with_password(
        db_session,
        username=payload.username,
        password=payload.password,
        ip_address=extract_safe_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    _set_auth_cookies(
        response,
        settings=settings,
        raw_session_token=raw_token,
        csrf_token=csrf_token,
    )
    response.headers[CSRF_HEADER_NAME] = csrf_token
    return me


@router.post(
    "/google",
    response_model=GoogleAuthInitResponse,
    status_code=status.HTTP_200_OK,
    summary="Initiate Google OpenID Connect login",
)
async def initiate_google_login(
    request: Request,
    response: Response,
    settings: AppSettings,
    google_client: GoogleClientDep,
    payload: GoogleAuthInitRequest | None = Body(default=None),
) -> GoogleAuthInitResponse:
    """Create PKCE/state/nonce transaction cookie and return Google authorization URL."""
    service = _build_auth_service(request, settings, google_client)
    result, signed_tx = await service.initiate_google_login(
        next_path=payload.next_path if payload else None,
    )
    response.set_cookie(
        key=OAUTH_TX_COOKIE_NAME,
        value=signed_tx,
        max_age=OAUTH_TX_TTL_SECONDS,
        httponly=True,
        **_cookie_policy(settings),
    )
    return result


@router.get(
    "/google/callback",
    summary="Handle Google OAuth callback and issue secure session cookie",
)
async def google_oauth_callback(
    request: Request,
    db_session: DbSession,
    settings: AppSettings,
    google_client: GoogleClientDep,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    """Validate callback parameters, issue HttpOnly session cookie, and redirect cleanly."""
    service = _build_auth_service(request, settings, google_client)
    signed_tx = request.cookies.get(OAUTH_TX_COOKIE_NAME)
    frontend_base = str(settings.frontend_app_url).rstrip("/")
    cookie_policy = _cookie_policy(settings)

    try:
        completion = await service.complete_google_callback(
            db_session,
            code=code,
            state=state,
            oauth_error=error,
            signed_tx_cookie=signed_tx,
            ip_address=extract_safe_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
    except AppError as exc:
        error_query = urlencode({"auth_error": exc.error_code})
        err_redirect = RedirectResponse(
            url=f"{frontend_base}/login?{error_query}",
            status_code=status.HTTP_302_FOUND,
        )
        err_redirect.delete_cookie(
            key=OAUTH_TX_COOKIE_NAME,
            httponly=True,
            **cookie_policy,
        )
        return err_redirect

    redirect = RedirectResponse(
        url=f"{frontend_base}{completion.redirect_path}",
        status_code=status.HTTP_302_FOUND,
    )
    redirect.delete_cookie(
        key=OAUTH_TX_COOKIE_NAME,
        httponly=True,
        **cookie_policy,
    )
    _set_auth_cookies(
        redirect,
        settings=settings,
        raw_session_token=completion.raw_session_token,
        csrf_token=completion.csrf_token,
    )
    return redirect


@router.get(
    "/me",
    response_model=AuthMeResponse,
    summary="Restore current authenticated session and user workspaces",
)
async def get_current_session(
    request: Request,
    response: Response,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    google_client: GoogleClientDep,
) -> AuthMeResponse:
    """Return active user profile, memberships, session metadata, and refresh CSRF cookie."""
    service = _build_auth_service(request, settings, google_client)
    response.headers[CSRF_HEADER_NAME] = auth.csrf_token
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=auth.csrf_token,
        max_age=SESSION_IDLE_TTL_SECONDS,
        httponly=False,
        **_cookie_policy(settings),
    )
    return await service.build_me_response(
        db_session,
        user=auth.user,
        current_session=auth.session,
        csrf_token=auth.csrf_token,
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke current session and clear cookies",
)
async def logout(
    request: Request,
    response: Response,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    google_client: GoogleClientDep,
) -> MessageResponse:
    """Revoke current session on server and clear session/CSRF cookies."""
    service = _build_auth_service(request, settings, google_client)
    await service.logout(
        db_session,
        user_id=auth.user.id,
        session_id=auth.session.id,
        ip_address=extract_safe_client_ip(request),
    )
    _clear_auth_cookies(response, settings=settings)
    return MessageResponse(message="Logged out successfully.")


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    summary="List active multi-device sessions",
)
async def list_sessions(
    request: Request,
    db_session: DbSession,
    auth: CurrentAuth,
    settings: AppSettings,
    google_client: GoogleClientDep,
) -> SessionListResponse:
    """Return all active sessions belonging to the authenticated user."""
    service = _build_auth_service(request, settings, google_client)
    sessions = await service.list_active_sessions(
        db_session,
        user_id=auth.user.id,
        current_session_id=auth.session.id,
    )
    return SessionListResponse(sessions=sessions)


@router.delete(
    "/sessions/{session_id}",
    response_model=MessageResponse,
    summary="Revoke a specific session belonging to current user",
)
async def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    response: Response,
    db_session: DbSession,
    auth: CsrfProtectedAuth,
    settings: AppSettings,
    google_client: GoogleClientDep,
) -> MessageResponse:
    """Revoke another device session (or current session) owned by current user."""
    service = _build_auth_service(request, settings, google_client)
    await service.revoke_user_session(
        db_session,
        user_id=auth.user.id,
        target_session_id=session_id,
        ip_address=extract_safe_client_ip(request),
    )
    if session_id == auth.session.id:
        _clear_auth_cookies(response, settings=settings)
    return MessageResponse(message="Session revoked.")
