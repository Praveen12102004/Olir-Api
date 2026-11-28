"""Authentication service orchestrating Google OIDC, signup transactions, and sessions."""

import functools
import hmac
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import anyio
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.constants import (
    ACCOUNT_LOCKOUT_SECONDS,
    MAX_PASSWORD_FAILURES,
    MAX_USER_AGENT_LENGTH,
    OAUTH_TX_TTL_SECONDS,
    SESSION_IDLE_TTL_SECONDS,
)
from app.core.exceptions import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    RateLimitExceededError,
    UnauthorizedError,
)
from app.core.security import (
    DUMMY_PBKDF2_HASH,
    OAuthTransactionPayload,
    compute_csrf_token,
    generate_opaque_token,
    generate_pkce_pair,
    hash_session_token,
    sign_oauth_transaction,
    verify_oauth_transaction,
    verify_password,
)
from app.integrations.google.client import GoogleOIDCProvider
from app.integrations.google.schemas import GoogleUserClaims
from app.modules.audit.constants import (
    AUDIT_ACTION_LOGIN_EMAIL_CONFLICT,
    AUDIT_ACTION_LOGIN_FAILED,
    AUDIT_ACTION_LOGIN_SUCCEEDED,
    AUDIT_ACTION_LOGOUT,
    AUDIT_ACTION_SESSION_REVOKED,
    AUDIT_ACTION_SIGNUP_SUCCEEDED,
)
from app.modules.audit.service import AuditService
from app.modules.auth.constants import IdentityProvider, SessionRevocationReason
from app.modules.auth.models import UserSession
from app.modules.auth.repository import AuthRepository
from app.modules.auth.schemas import AuthMeResponse, AuthSessionInfo, GoogleAuthInitResponse
from app.modules.organisations.service import OrganisationService
from app.modules.users.constants import UserStatus
from app.modules.users.schemas import UserPublicResponse
from app.modules.users.service import UserService
from app.shared.utilities.datetime_utils import utc_now
from app.shared.validators import normalize_email, validate_safe_redirect_path


@dataclass(frozen=True, slots=True)
class LoginCompletionResult:
    """Artifacts returned after a successful OIDC login or signup."""

    raw_session_token: str
    csrf_token: str
    redirect_path: str
    user_id: uuid.UUID


class AuthService:
    """Orchestrates Google OIDC authentication, user provisioning, and sessions."""

    def __init__(
        self,
        *,
        settings: Settings,
        google_client: GoogleOIDCProvider,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._settings = settings
        self._google = google_client
        self._audit = AuditService(session_factory=session_factory)
        self._users = UserService(audit_service=self._audit)
        self._orgs = OrganisationService()

    async def initiate_google_login(
        self,
        *,
        next_path: str | None,
    ) -> tuple[GoogleAuthInitResponse, str]:
        """Generate PKCE/state/nonce transaction cookie and Google authorization URL."""
        state = generate_opaque_token(24)
        nonce = generate_opaque_token(24)
        pkce = generate_pkce_pair()
        safe_next = validate_safe_redirect_path(next_path, default="/dashboard")

        tx_payload = OAuthTransactionPayload(
            state=state,
            nonce=nonce,
            code_verifier=pkce.code_verifier,
            next_path=safe_next,
            issued_at=int(time.time()),
        )
        signed_tx = sign_oauth_transaction(
            tx_payload,
            self._settings.oauth_tx_signing_secret.get_secret_value(),
        )
        authorization_url = await self._google.build_authorization_url(
            state=state,
            nonce=nonce,
            code_challenge=pkce.code_challenge,
        )
        return (
            GoogleAuthInitResponse(
                authorization_url=authorization_url,
                expires_in=OAUTH_TX_TTL_SECONDS,
            ),
            signed_tx,
        )

    async def complete_google_callback(
        self,
        session: AsyncSession,
        *,
        code: str | None,
        state: str | None,
        oauth_error: str | None,
        signed_tx_cookie: str | None,
        ip_address: str | None,
        user_agent: str | None,
    ) -> LoginCompletionResult:
        """Verify OAuth state/PKCE/ID token and execute atomic login or signup."""
        if oauth_error:
            await self._record_failed_login(
                reason=f"provider_error:{oauth_error[:40]}",
                ip_address=ip_address,
            )
            raise UnauthorizedError(
                "Google authentication was cancelled or denied.",
                code="AUTH_GOOGLE_DENIED",
            )

        if not signed_tx_cookie:
            await self._record_failed_login(
                reason="missing_oauth_tx_cookie",
                ip_address=ip_address,
            )
            raise UnauthorizedError(
                "Authentication session expired or missing. Please try signing in again.",
                code="AUTH_INVALID_OAUTH_TRANSACTION",
            )

        tx = verify_oauth_transaction(
            signed_tx_cookie,
            self._settings.oauth_tx_signing_secret.get_secret_value(),
            max_age_seconds=OAUTH_TX_TTL_SECONDS,
        )
        if tx is None:
            await self._record_failed_login(
                reason="invalid_or_expired_oauth_tx",
                ip_address=ip_address,
            )
            raise UnauthorizedError(
                "Authentication transaction expired. Please try signing in again.",
                code="AUTH_INVALID_OAUTH_TRANSACTION",
            )

        if not state or not hmac.compare_digest(state, tx.state):
            await self._record_failed_login(reason="invalid_state", ip_address=ip_address)
            raise UnauthorizedError(
                "Invalid authentication state. Please try signing in again.",
                code="AUTH_INVALID_OAUTH_STATE",
            )

        if not code:
            await self._record_failed_login(reason="missing_code", ip_address=ip_address)
            raise UnauthorizedError(
                "Missing authorization code from Google.",
                code="AUTH_MISSING_CODE",
            )

        try:
            id_token = await self._google.exchange_code_for_id_token(
                code=code,
                code_verifier=tx.code_verifier,
            )
            claims = await self._google.verify_id_token(
                id_token=id_token,
                expected_nonce=tx.nonce,
            )
        except UnauthorizedError as exc:
            await self._record_failed_login(reason=exc.error_code, ip_address=ip_address)
            raise

        return await self._authenticate_claims(
            session,
            claims=claims,
            next_path=tx.next_path,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    async def _authenticate_claims(
        self,
        session: AsyncSession,
        *,
        claims: GoogleUserClaims,
        next_path: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> LoginCompletionResult:
        auth_repo = AuthRepository(session)
        now = utc_now()
        clean_ua = user_agent[:MAX_USER_AGENT_LENGTH] if user_agent else None

        existing_identity = await auth_repo.get_identity(
            provider=IdentityProvider.GOOGLE.value,
            provider_subject=claims.sub,
        )
        if existing_identity is not None:
            return await self._login_existing_identity(
                session,
                auth_repo=auth_repo,
                user_id=existing_identity.user_id,
                identity_id=existing_identity.id,
                claims=claims,
                next_path=next_path,
                ip_address=ip_address,
                user_agent=clean_ua,
                now=now,
            )

        # Never auto-link accounts solely because email matches.
        existing_email_user = await self._users.get_active_user_by_normalized_email(
            session, claims.email
        )
        if existing_email_user is not None:
            await self._audit.record_standalone_event(
                actor_user_id=existing_email_user.id,
                action=AUDIT_ACTION_LOGIN_EMAIL_CONFLICT,
                resource_type="user",
                resource_id=existing_email_user.id,
                ip_address=ip_address,
                metadata={"provider": IdentityProvider.GOOGLE.value},
            )
            raise ConflictError(
                "An account with this email already exists and requires manual linking.",
                code="AUTH_ACCOUNT_LINKING_REQUIRED",
            )

        try:
            user = await self._users.create_user_for_signup(
                session,
                email=claims.email,
                name=claims.name,
                given_name=claims.given_name,
                family_name=claims.family_name,
                avatar_url=claims.picture,
                locale=claims.locale,
                email_verified=claims.email_verified,
                login_at=now,
            )
            await auth_repo.create_identity(
                user_id=user.id,
                provider=IdentityProvider.GOOGLE.value,
                provider_subject=claims.sub,
                provider_email=normalize_email(claims.email),
                provider_email_verified=claims.email_verified,
                last_used_at=now,
            )
            personal_org = await self._orgs.create_personal_organisation(
                session,
                user_id=user.id,
                display_name=user.display_name,
                joined_at=now,
            )
            raw_token, csrf_token, _session_row = await self._issue_session(
                auth_repo=auth_repo,
                user_id=user.id,
                ip_address=ip_address,
                user_agent=clean_ua,
                now=now,
            )
            await self._audit.record_event(
                session,
                organisation_id=personal_org.id,
                actor_user_id=user.id,
                action=AUDIT_ACTION_SIGNUP_SUCCEEDED,
                resource_type="user",
                resource_id=user.id,
                ip_address=ip_address,
                metadata={"provider": IdentityProvider.GOOGLE.value},
            )
            await session.commit()
            return LoginCompletionResult(
                raw_session_token=raw_token,
                csrf_token=csrf_token,
                redirect_path=next_path,
                user_id=user.id,
            )
        except IntegrityError as exc:
            await session.rollback()
            # Handle concurrent duplicate signup for the same Google subject safely.
            raced_identity = await auth_repo.get_identity(
                provider=IdentityProvider.GOOGLE.value,
                provider_subject=claims.sub,
            )
            if raced_identity is not None:
                return await self._login_existing_identity(
                    session,
                    auth_repo=auth_repo,
                    user_id=raced_identity.user_id,
                    identity_id=raced_identity.id,
                    claims=claims,
                    next_path=next_path,
                    ip_address=ip_address,
                    user_agent=clean_ua,
                    now=utc_now(),
                )
            raise ConflictError(
                "An account conflict occurred during signup. Please try signing in again.",
                code="AUTH_ACCOUNT_LINKING_REQUIRED",
            ) from exc

    async def _login_existing_identity(
        self,
        session: AsyncSession,
        *,
        auth_repo: AuthRepository,
        user_id: uuid.UUID,
        identity_id: uuid.UUID,
        claims: GoogleUserClaims,
        next_path: str,
        ip_address: str | None,
        user_agent: str | None,
        now: datetime,
    ) -> LoginCompletionResult:
        user = await self._users.get_user_by_id(session, user_id)
        if user is None or user.status != UserStatus.ACTIVE.value:
            await self._audit.record_standalone_event(
                actor_user_id=user_id,
                action=AUDIT_ACTION_LOGIN_FAILED,
                resource_type="user",
                resource_id=user_id,
                ip_address=ip_address,
                metadata={"reason": "account_disabled"},
            )
            raise ForbiddenError(
                "This account is suspended or disabled.",
                code="AUTH_ACCOUNT_DISABLED",
            )

        await auth_repo.touch_identity_usage(
            identity_id,
            used_at=now,
            provider_email=normalize_email(claims.email),
            provider_email_verified=claims.email_verified,
        )
        await self._users.record_user_login(
            session,
            user_id=user.id,
            login_at=now,
        )
        raw_token, csrf_token, _session_row = await self._issue_session(
            auth_repo=auth_repo,
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            now=now,
        )
        await self._audit.record_event(
            session,
            actor_user_id=user.id,
            action=AUDIT_ACTION_LOGIN_SUCCEEDED,
            resource_type="user",
            resource_id=user.id,
            ip_address=ip_address,
            metadata={"provider": IdentityProvider.GOOGLE.value},
        )
        await session.commit()
        return LoginCompletionResult(
            raw_session_token=raw_token,
            csrf_token=csrf_token,
            redirect_path=next_path,
            user_id=user.id,
        )

    async def _issue_session(
        self,
        *,
        auth_repo: AuthRepository,
        user_id: uuid.UUID,
        ip_address: str | None,
        user_agent: str | None,
        now: datetime,
    ) -> tuple[str, str, UserSession]:
        raw_token = generate_opaque_token(32)
        token_hash = hash_session_token(
            raw_token,
            self._settings.session_hmac_secret.get_secret_value(),
        )
        session_row = await auth_repo.create_session(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=now + timedelta(seconds=SESSION_IDLE_TTL_SECONDS),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        csrf_token = compute_csrf_token(
            str(session_row.id),
            str(user_id),
            self._settings.csrf_hmac_secret.get_secret_value(),
        )
        return raw_token, csrf_token, session_row

    async def login_with_password(
        self,
        session: AsyncSession,
        *,
        username: str,
        password: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> tuple[str, str, AuthMeResponse]:
        """Authenticate local username + salted/peppered PBKDF2-HMAC-SHA256 password."""
        auth_repo = AuthRepository(session)
        now = utc_now()
        clean_ua = user_agent[:MAX_USER_AGENT_LENGTH] if user_agent else None
        username_normalized = username.strip().lower()
        pepper = self._settings.password_pepper.get_secret_value()

        credential = await auth_repo.get_credential_by_username(username_normalized)
        if credential is None:
            # Constant-time dummy PBKDF2 run prevents username-enumeration timing side channel.
            await anyio.to_thread.run_sync(
                functools.partial(
                    verify_password,
                    password,
                    DUMMY_PBKDF2_HASH,
                    pepper=pepper,
                )
            )
            await self._audit.record_standalone_event(
                action=AUDIT_ACTION_LOGIN_FAILED,
                resource_type="local_credential",
                ip_address=ip_address,
                metadata={"reason": "invalid_credentials", "provider": "local_password"},
            )
            raise UnauthorizedError(
                "Invalid username or password.",
                code="AUTH_INVALID_CREDENTIALS",
            )

        if credential.locked_until is not None and credential.locked_until > now:
            await self._audit.record_standalone_event(
                actor_user_id=credential.user_id,
                action=AUDIT_ACTION_LOGIN_FAILED,
                resource_type="user",
                resource_id=credential.user_id,
                ip_address=ip_address,
                metadata={"reason": "account_locked", "provider": "local_password"},
            )
            raise RateLimitExceededError(
                "Too many failed sign-in attempts. Please wait before trying again.",
                code="AUTH_ACCOUNT_LOCKED",
            )

        password_ok = await anyio.to_thread.run_sync(
            functools.partial(
                verify_password,
                password,
                credential.password_hash,
                pepper=pepper,
            )
        )
        if not password_ok:
            new_failures = credential.failed_attempts + 1
            locked_until = (
                now + timedelta(seconds=ACCOUNT_LOCKOUT_SECONDS)
                if new_failures >= MAX_PASSWORD_FAILURES
                else None
            )
            await auth_repo.record_password_failure(
                credential.user_id,
                failed_attempts=new_failures,
                locked_until=locked_until,
            )
            await session.commit()
            await self._audit.record_standalone_event(
                actor_user_id=credential.user_id,
                action=AUDIT_ACTION_LOGIN_FAILED,
                resource_type="user",
                resource_id=credential.user_id,
                ip_address=ip_address,
                metadata={"reason": "invalid_credentials", "provider": "local_password"},
            )
            raise UnauthorizedError(
                "Invalid username or password.",
                code="AUTH_INVALID_CREDENTIALS",
            )

        user = await self._users.get_user_by_id(session, credential.user_id)
        if user is None or user.status != UserStatus.ACTIVE.value:
            await self._audit.record_standalone_event(
                actor_user_id=credential.user_id,
                action=AUDIT_ACTION_LOGIN_FAILED,
                resource_type="user",
                resource_id=credential.user_id,
                ip_address=ip_address,
                metadata={"reason": "account_disabled", "provider": "local_password"},
            )
            raise ForbiddenError(
                "This account is suspended or disabled.",
                code="AUTH_ACCOUNT_DISABLED",
            )

        await auth_repo.reset_password_failures(user.id)
        await self._users.record_user_login(session, user_id=user.id, login_at=now)
        raw_token, csrf_token, session_row = await self._issue_session(
            auth_repo=auth_repo,
            user_id=user.id,
            ip_address=ip_address,
            user_agent=clean_ua,
            now=now,
        )
        await self._audit.record_event(
            session,
            actor_user_id=user.id,
            action=AUDIT_ACTION_LOGIN_SUCCEEDED,
            resource_type="user",
            resource_id=user.id,
            ip_address=ip_address,
            metadata={"provider": "local_password"},
        )
        await session.commit()
        me = await self.build_me_response(
            session,
            user=user,
            current_session=session_row,
            csrf_token=csrf_token,
        )
        return raw_token, csrf_token, me

    async def _record_failed_login(self, *, reason: str, ip_address: str | None) -> None:
        await self._audit.record_standalone_event(
            action=AUDIT_ACTION_LOGIN_FAILED,
            resource_type="oauth_attempt",
            ip_address=ip_address,
            metadata={"reason": reason, "provider": IdentityProvider.GOOGLE.value},
        )

    async def build_me_response(
        self,
        session: AsyncSession,
        *,
        user: UserPublicResponse,
        current_session: UserSession,
        csrf_token: str,
    ) -> AuthMeResponse:
        """Assemble current user, active session metadata, and workspace memberships."""
        orgs_page = await self._orgs.list_user_organisations(session, user_id=user.id)
        return AuthMeResponse(
            user=user,
            organisations=orgs_page.items,
            session=self._to_session_info(current_session, is_current=True),
            csrf_token=csrf_token,
        )

    async def logout(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        ip_address: str | None,
    ) -> None:
        """Revoke the current server-side session and emit audit event."""
        auth_repo = AuthRepository(session)
        await auth_repo.revoke_session(
            session_id=session_id,
            user_id=user_id,
            revoked_at=utc_now(),
            reason=SessionRevocationReason.LOGOUT.value,
        )
        await self._audit.record_event(
            session,
            actor_user_id=user_id,
            action=AUDIT_ACTION_LOGOUT,
            resource_type="user_session",
            resource_id=session_id,
            ip_address=ip_address,
        )
        await session.commit()

    async def list_active_sessions(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        current_session_id: uuid.UUID,
    ) -> list[AuthSessionInfo]:
        """List all active sessions belonging to user_id."""
        auth_repo = AuthRepository(session)
        rows = await auth_repo.list_active_sessions_for_user(
            user_id=user_id,
            now=utc_now(),
        )
        return [
            self._to_session_info(row, is_current=(row.id == current_session_id)) for row in rows
        ]

    async def revoke_user_session(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        target_session_id: uuid.UUID,
        ip_address: str | None,
    ) -> None:
        """Revoke an active session owned strictly by user_id."""
        auth_repo = AuthRepository(session)
        revoked = await auth_repo.revoke_session(
            session_id=target_session_id,
            user_id=user_id,
            revoked_at=utc_now(),
            reason=SessionRevocationReason.USER_REVOKED.value,
        )
        if not revoked:
            raise NotFoundError("Session not found.", code="SESSION_NOT_FOUND")
        await self._audit.record_event(
            session,
            actor_user_id=user_id,
            action=AUDIT_ACTION_SESSION_REVOKED,
            resource_type="user_session",
            resource_id=target_session_id,
            ip_address=ip_address,
        )
        await session.commit()

    @staticmethod
    def _to_session_info(session_row: UserSession, *, is_current: bool) -> AuthSessionInfo:
        return AuthSessionInfo(
            id=session_row.id,
            created_at=session_row.created_at,
            last_seen_at=session_row.last_seen_at,
            expires_at=session_row.expires_at,
            ip_address=str(session_row.ip_address) if session_row.ip_address is not None else None,
            user_agent=session_row.user_agent,
            is_current=is_current,
        )
