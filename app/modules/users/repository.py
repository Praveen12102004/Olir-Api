"""Typed SQLAlchemy 2.x repository for app.users and app.user_preferences."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.users.constants import PlatformRole, UserStatus
from app.modules.users.models import User, UserPreference


class UserRepository:
    """Data access layer for users and user preferences."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_user(
        self,
        *,
        email: str,
        email_normalized: str,
        display_name: str,
        given_name: str | None = None,
        family_name: str | None = None,
        avatar_url: str | None = None,
        locale: str = "en-IN",
        timezone: str = "UTC",
        platform_role: str = PlatformRole.USER.value,
        email_verified: bool = False,
        last_login_at: datetime | None = None,
    ) -> User:
        """Insert a new user record and flush to assign primary key and defaults."""
        user = User(
            email=email,
            email_normalized=email_normalized,
            display_name=display_name,
            given_name=given_name,
            family_name=family_name,
            avatar_url=avatar_url,
            locale=locale,
            timezone=timezone,
            platform_role=platform_role,
            status=UserStatus.ACTIVE.value,
            email_verified=email_verified,
            last_login_at=last_login_at,
        )
        self._session.add(user)
        await self._session.flush()
        return user

    async def create_default_preferences(
        self,
        *,
        user_id: uuid.UUID,
        preferences: dict[str, Any] | None = None,
    ) -> UserPreference:
        """Create initial preference row for a newly registered user."""
        row = UserPreference(
            user_id=user_id,
            preferences=preferences or {},
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        """Fetch user by primary key."""
        stmt = select(User).where(User.id == user_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_active_by_normalized_email(self, email_normalized: str) -> User | None:
        """Fetch non-deleted user matching canonical normalized email."""
        stmt = select(User).where(
            User.email_normalized == email_normalized,
            User.deleted_at.is_(None),
            User.status != UserStatus.DELETED.value,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def update_profile(
        self,
        user_id: uuid.UUID,
        *,
        display_name: str | None = None,
        given_name: str | None = None,
        family_name: str | None = None,
        locale: str | None = None,
        timezone: str | None = None,
        update_given_name: bool = False,
        update_family_name: bool = False,
    ) -> User | None:
        """Update mutable user profile attributes and return updated row."""
        values: dict[str, Any] = {}
        if display_name is not None:
            values["display_name"] = display_name
        if update_given_name:
            values["given_name"] = given_name
        if update_family_name:
            values["family_name"] = family_name
        if locale is not None:
            values["locale"] = locale
        if timezone is not None:
            values["timezone"] = timezone

        if not values:
            return await self.get_by_id(user_id)

        stmt = (
            update(User)
            .where(User.id == user_id, User.deleted_at.is_(None))
            .values(**values)
            .returning(User)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def update_last_login(self, user_id: uuid.UUID, login_at: datetime) -> None:
        """Update last_login_at timestamp on successful authentication."""
        stmt = update(User).where(User.id == user_id).values(last_login_at=login_at)
        await self._session.execute(stmt)

    async def update_platform_role(self, user_id: uuid.UUID, platform_role: str) -> None:
        """Assign platform_role on an existing user."""
        stmt = update(User).where(User.id == user_id).values(platform_role=platform_role)
        await self._session.execute(stmt)

    async def list_users_for_admin(
        self,
        *,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[User], int]:
        """List non-deleted users cleanly for admin governance without confidential fields."""
        base_filter = [User.deleted_at.is_(None), User.status != UserStatus.DELETED.value]
        if search and search.strip():
            term = f"%{search.strip().lower()}%"
            base_filter.append(
                or_(
                    User.email_normalized.like(term),
                    func.lower(User.display_name).like(term),
                )
            )
        count_stmt = select(func.count(User.id)).where(*base_filter)
        total = int((await self._session.scalar(count_stmt)) or 0)
        stmt = (
            select(User)
            .where(*base_filter)
            .order_by(User.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await self._session.scalars(stmt)).all())
        return rows, total

    async def update_admin_user_controls(
        self,
        user_id: uuid.UUID,
        *,
        status: str | None = None,
        platform_role: str | None = None,
    ) -> User | None:
        """Update status or platform role on an existing non-deleted user."""
        values: dict[str, Any] = {}
        if status is not None:
            values["status"] = status
        if platform_role is not None:
            values["platform_role"] = platform_role
        if not values:
            return await self.get_by_id(user_id)
        stmt = (
            update(User)
            .where(
                User.id == user_id,
                User.deleted_at.is_(None),
                User.status != UserStatus.DELETED.value,
            )
            .values(**values)
            .returning(User)
        )
        res = await self._session.execute(stmt)
        return res.scalar_one_or_none()

    async def get_preferences(self, user_id: uuid.UUID) -> UserPreference | None:
        """Fetch user's preference row."""
        stmt = select(UserPreference).where(UserPreference.user_id == user_id)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def upsert_preferences(
        self,
        user_id: uuid.UUID,
        preferences: dict[str, Any],
    ) -> UserPreference:
        """Atomically insert or update user preferences JSONB payload."""
        stmt = (
            pg_insert(UserPreference)
            .values(user_id=user_id, preferences=preferences)
            .on_conflict_do_update(
                index_elements=[UserPreference.user_id],
                set_={"preferences": preferences},
            )
            .returning(UserPreference)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()
