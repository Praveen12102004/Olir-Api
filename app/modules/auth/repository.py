"""Typed SQLAlchemy 2.x repository for app.user_identities and app.user_sessions."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.models import UserCredential, UserIdentity, UserSession


class AuthRepository:
    """Data access layer for external identities and server-side sessions."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_identity(
        self,
        *,
        provider: str,
        provider_subject: str,
    ) -> UserIdentity | None:
        """Look up external identity by immutable (provider, provider_subject)."""
        stmt = select(UserIdentity).where(
            UserIdentity.provider == provider,
            UserIdentity.provider_subject == provider_subject,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_identity(
        self,
        *,
        user_id: uuid.UUID,
        provider: str,
        provider_subject: str,
        provider_email: str,
        provider_email_verified: bool,
        last_used_at: datetime | None = None,
    ) -> UserIdentity:
        """Persist a new external OIDC identity link."""
        identity = UserIdentity(
            user_id=user_id,
            provider=provider,
            provider_subject=provider_subject,
            provider_email=provider_email,
            provider_email_verified=provider_email_verified,
            last_used_at=last_used_at,
        )
        self._session.add(identity)
        await self._session.flush()
        return identity

    async def touch_identity_usage(
        self,
        identity_id: uuid.UUID,
        *,
        used_at: datetime,
        provider_email: str,
        provider_email_verified: bool,
    ) -> None:
        """Update identity usage timestamp and verified provider email snapshot."""
        stmt = (
            update(UserIdentity)
            .where(UserIdentity.id == identity_id)
            .values(
                last_used_at=used_at,
                provider_email=provider_email,
                provider_email_verified=provider_email_verified,
            )
        )
        await self._session.execute(stmt)

    async def create_session(
        self,
        *,
        user_id: uuid.UUID,
        token_hash: str,
        expires_at: datetime,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_info: dict[str, Any] | None = None,
    ) -> UserSession:
        """Persist a new hashed opaque session record."""
        session_row = UserSession(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
            device_info=device_info or {},
        )
        self._session.add(session_row)
        await self._session.flush()
        return session_row

    async def get_active_session_by_token_hash(
        self,
        token_hash: str,
        *,
        now: datetime,
    ) -> UserSession | None:
        """Fetch non-revoked, non-expired session matching token digest."""
        stmt = select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_session_by_id_for_user(
        self,
        *,
        session_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> UserSession | None:
        """Fetch a session owned strictly by the given user."""
        stmt = select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def list_active_sessions_for_user(
        self,
        *,
        user_id: uuid.UUID,
        now: datetime,
    ) -> list[UserSession]:
        """List active non-revoked sessions belonging to a user ordered newest first."""
        stmt = (
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
            .order_by(UserSession.last_seen_at.desc(), UserSession.created_at.desc())
        )
        result = await self._session.execute(stmt)
        return list(result.scalars().all())

    async def refresh_session_activity(
        self,
        session_id: uuid.UUID,
        *,
        last_seen_at: datetime,
        expires_at: datetime,
    ) -> None:
        """Update sliding expiration and last_seen_at on active session."""
        stmt = (
            update(UserSession)
            .where(UserSession.id == session_id, UserSession.revoked_at.is_(None))
            .values(last_seen_at=last_seen_at, expires_at=expires_at)
        )
        await self._session.execute(stmt)

    async def revoke_session(
        self,
        *,
        session_id: uuid.UUID,
        user_id: uuid.UUID,
        revoked_at: datetime,
        reason: str,
    ) -> bool:
        """Revoke an active session owned by user_id; return True if updated."""
        stmt = (
            update(UserSession)
            .where(
                UserSession.id == session_id,
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
            )
            .values(
                revoked_at=func.greatest(UserSession.created_at, revoked_at),
                revocation_reason=reason,
            )
            .returning(UserSession.id)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none() is not None

    async def revoke_all_user_sessions(
        self,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime,
        reason: str,
    ) -> int:
        """Revoke all active sessions for a user and return count revoked."""
        stmt = (
            update(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
            )
            .values(
                revoked_at=func.greatest(UserSession.created_at, revoked_at),
                revocation_reason=reason,
            )
            .returning(UserSession.id)
        )
        result = await self._session.execute(stmt)
        return len(result.scalars().all())

    async def get_credential_by_username(
        self,
        username_normalized: str,
    ) -> UserCredential | None:
        """Fetch local password credential by canonical normalized username."""
        stmt = select(UserCredential).where(
            UserCredential.username_normalized == username_normalized,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def upsert_credential(
        self,
        *,
        user_id: uuid.UUID,
        username: str,
        username_normalized: str,
        password_hash: str,
        updated_at: datetime,
    ) -> UserCredential:
        """Create or update local password credential for a user."""
        stmt = (
            pg_insert(UserCredential)
            .values(
                user_id=user_id,
                username=username,
                username_normalized=username_normalized,
                password_hash=password_hash,
                password_updated_at=updated_at,
                failed_attempts=0,
                locked_until=None,
            )
            .on_conflict_do_update(
                index_elements=[UserCredential.user_id],
                set_={
                    "username": username,
                    "username_normalized": username_normalized,
                    "password_hash": password_hash,
                    "password_updated_at": updated_at,
                    "failed_attempts": 0,
                    "locked_until": None,
                },
            )
            .returning(UserCredential)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def record_password_failure(
        self,
        user_id: uuid.UUID,
        *,
        failed_attempts: int,
        locked_until: datetime | None,
    ) -> None:
        """Update consecutive failure count and optional temporary lockout timestamp."""
        stmt = (
            update(UserCredential)
            .where(UserCredential.user_id == user_id)
            .values(failed_attempts=failed_attempts, locked_until=locked_until)
        )
        await self._session.execute(stmt)

    async def reset_password_failures(self, user_id: uuid.UUID) -> None:
        """Clear consecutive failed attempt counters upon successful password login."""
        stmt = (
            update(UserCredential)
            .where(UserCredential.user_id == user_id)
            .values(failed_attempts=0, locked_until=None)
        )
        await self._session.execute(stmt)
