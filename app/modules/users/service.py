"""Service layer and cross-module contracts for users and preferences."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import (
    DEFAULT_USER_LOCALE,
    DEFAULT_USER_TIMEZONE,
    MAX_DISPLAY_NAME_LENGTH,
)
from app.core.exceptions import BadRequestError, NotFoundError
from app.modules.audit.constants import (
    AUDIT_ACTION_ADMIN_USER_UPDATED,
    AUDIT_ACTION_PREFERENCES_UPDATED,
    AUDIT_ACTION_PROFILE_UPDATED,
)
from app.modules.audit.service import AuditService
from app.modules.users.constants import PlatformRole, UserStatus
from app.modules.users.models import User
from app.modules.users.repository import UserRepository
from app.modules.users.schemas import (
    UserPreferencesResponse,
    UserPreferencesUpdateRequest,
    UserProfileUpdateRequest,
    UserPublicResponse,
)
from app.shared.validators import normalize_email, validate_bcp47_locale


def _safe_locale(candidate: str | None) -> str:
    if not candidate:
        return DEFAULT_USER_LOCALE
    try:
        return validate_bcp47_locale(candidate)
    except ValueError:
        return DEFAULT_USER_LOCALE


def _derive_display_name(
    *,
    name: str | None,
    given_name: str | None,
    email: str,
) -> str:
    candidate = (name or given_name or email.split("@", 1)[0]).strip()
    return (candidate or "User")[:MAX_DISPLAY_NAME_LENGTH]


class UserService:
    """Business logic and cross-module contracts for platform users."""

    def __init__(self, audit_service: AuditService | None = None) -> None:
        self._audit = audit_service or AuditService()

    @staticmethod
    def to_public_dto(user: User) -> UserPublicResponse:
        """Map User ORM model to public-safe Pydantic DTO."""
        return UserPublicResponse.model_validate(user)

    async def create_user_for_signup(
        self,
        session: AsyncSession,
        *,
        email: str,
        name: str | None,
        given_name: str | None,
        family_name: str | None,
        avatar_url: str | None,
        locale: str | None,
        email_verified: bool,
        login_at: datetime,
        platform_role: str = PlatformRole.USER.value,
    ) -> UserPublicResponse:
        """Create user and default preferences inside caller's atomic signup transaction."""
        repo = UserRepository(session)
        normalized = normalize_email(email)
        user = await repo.create_user(
            email=email.strip(),
            email_normalized=normalized,
            display_name=_derive_display_name(name=name, given_name=given_name, email=email),
            given_name=given_name[:80] if given_name else None,
            family_name=family_name[:80] if family_name else None,
            avatar_url=avatar_url[:2048] if avatar_url else None,
            locale=_safe_locale(locale),
            timezone=DEFAULT_USER_TIMEZONE,
            platform_role=platform_role,
            email_verified=email_verified,
            last_login_at=login_at,
        )
        await repo.create_default_preferences(user_id=user.id)
        return self.to_public_dto(user)

    async def ensure_admin_role(self, session: AsyncSession, *, user_id: uuid.UUID) -> None:
        """Promote an existing user account to platform admin."""
        repo = UserRepository(session)
        await repo.update_platform_role(user_id, PlatformRole.ADMIN.value)

    async def get_user_by_id(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
    ) -> UserPublicResponse | None:
        """Fetch user DTO by ID."""
        repo = UserRepository(session)
        user = await repo.get_by_id(user_id)
        return None if user is None else self.to_public_dto(user)

    async def get_active_user_by_normalized_email(
        self,
        session: AsyncSession,
        email: str,
    ) -> UserPublicResponse | None:
        """Look up active user by normalized email for conflict detection."""
        repo = UserRepository(session)
        normalized = normalize_email(email)
        user = await repo.get_active_by_normalized_email(normalized)
        return None if user is None else self.to_public_dto(user)

    async def record_user_login(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        login_at: datetime,
    ) -> None:
        """Update last_login_at timestamp during OIDC login."""
        repo = UserRepository(session)
        await repo.update_last_login(user_id, login_at)

    async def get_profile(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
    ) -> UserPublicResponse:
        """Retrieve authenticated user's profile."""
        repo = UserRepository(session)
        user = await repo.get_by_id(user_id)
        if user is None or user.status == UserStatus.DELETED.value or user.deleted_at is not None:
            raise NotFoundError("User profile not found.", code="USER_NOT_FOUND")
        return self.to_public_dto(user)

    async def update_profile(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: UserProfileUpdateRequest,
        ip_address: str | None = None,
    ) -> UserPublicResponse:
        """Update mutable user profile fields and persist an audit event."""
        repo = UserRepository(session)
        fields_set = payload.model_fields_set
        updated = await repo.update_profile(
            user_id,
            display_name=payload.display_name,
            given_name=payload.given_name,
            family_name=payload.family_name,
            locale=payload.locale,
            timezone=payload.timezone,
            update_given_name="given_name" in fields_set,
            update_family_name="family_name" in fields_set,
        )
        if updated is None:
            raise NotFoundError("User profile not found.", code="USER_NOT_FOUND")

        if fields_set:
            await self._audit.record_event(
                session,
                actor_user_id=user_id,
                action=AUDIT_ACTION_PROFILE_UPDATED,
                resource_type="user",
                resource_id=user_id,
                ip_address=ip_address,
                metadata={"updated_fields": sorted(fields_set)},
            )
        await session.commit()
        return self.to_public_dto(updated)

    async def get_preferences(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
    ) -> UserPreferencesResponse:
        """Fetch user preferences or initialize default empty preferences if absent."""
        repo = UserRepository(session)
        prefs = await repo.get_preferences(user_id)
        if prefs is None:
            prefs = await repo.upsert_preferences(user_id, {})
            await session.commit()
        return UserPreferencesResponse(
            preferences=dict(prefs.preferences),
            updated_at=prefs.updated_at,
        )

    async def update_preferences(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        payload: UserPreferencesUpdateRequest,
        ip_address: str | None = None,
    ) -> UserPreferencesResponse:
        """Replace user preferences safely inside a transaction."""
        repo = UserRepository(session)
        cleaned: dict[str, Any] = dict(payload.preferences)
        prefs = await repo.upsert_preferences(user_id, cleaned)
        await self._audit.record_event(
            session,
            actor_user_id=user_id,
            action=AUDIT_ACTION_PREFERENCES_UPDATED,
            resource_type="user_preferences",
            resource_id=user_id,
            ip_address=ip_address,
            metadata={"keys": sorted(cleaned.keys())},
        )
        await session.commit()
        return UserPreferencesResponse(
            preferences=dict(prefs.preferences),
            updated_at=prefs.updated_at,
        )

    async def list_users_for_admin(
        self,
        session: AsyncSession,
        *,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[UserPublicResponse], int]:
        """List non-deleted user accounts for admin governance."""
        repo = UserRepository(session)
        rows, total = await repo.list_users_for_admin(search=search, limit=limit, offset=offset)
        return [self.to_public_dto(row) for row in rows], total

    async def update_user_admin_controls(
        self,
        session: AsyncSession,
        *,
        actor_user_id: uuid.UUID,
        target_user_id: uuid.UUID,
        status: str | None = None,
        platform_role: str | None = None,
        ip_address: str | None = None,
    ) -> UserPublicResponse:
        """Allow admins to suspend/reactivate or assign roles while preventing self-lockout."""
        if actor_user_id == target_user_id and (
            status == UserStatus.SUSPENDED.value
            or (platform_role is not None and platform_role != PlatformRole.ADMIN.value)
        ):
            raise BadRequestError(
                "Administrators cannot suspend or demote their own active account.",
                code="SELF_GOVERNANCE_BLOCKED",
            )
        repo = UserRepository(session)
        updated = await repo.update_admin_user_controls(
            target_user_id,
            status=status,
            platform_role=platform_role,
        )
        if updated is None:
            raise NotFoundError("User not found.", code="USER_NOT_FOUND")
        await self._audit.record_event(
            session,
            actor_user_id=actor_user_id,
            action=AUDIT_ACTION_ADMIN_USER_UPDATED,
            resource_type="user",
            resource_id=target_user_id,
            ip_address=ip_address,
            metadata={"status": updated.status, "platform_role": updated.platform_role},
        )
        await session.commit()
        return self.to_public_dto(updated)
