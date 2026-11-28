"""Typed SQLAlchemy 2.x repository for app.organisations and app.organisation_members."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.organisations.constants import MembershipStatus, OrganisationStatus
from app.modules.organisations.models import Organisation, OrganisationMember


class OrganisationRepository:
    """Data access layer for multi-tenant workspaces and memberships."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_organisation(
        self,
        *,
        name: str,
        slug: str,
        organisation_type: str,
        created_by: uuid.UUID,
        settings: dict[str, Any] | None = None,
    ) -> Organisation:
        """Create a new organisation workspace."""
        organisation = Organisation(
            name=name,
            slug=slug,
            organisation_type=organisation_type,
            status=OrganisationStatus.ACTIVE.value,
            created_by=created_by,
            settings=settings or {},
        )
        self._session.add(organisation)
        await self._session.flush()
        return organisation

    async def add_member(
        self,
        *,
        organisation_id: uuid.UUID,
        user_id: uuid.UUID,
        role: str,
        membership_status: str = MembershipStatus.ACTIVE.value,
        invited_by: uuid.UUID | None = None,
        joined_at: datetime | None = None,
    ) -> OrganisationMember:
        """Insert a membership linking a user to an organisation with an explicit role."""
        member = OrganisationMember(
            organisation_id=organisation_id,
            user_id=user_id,
            role=role,
            membership_status=membership_status,
            invited_by=invited_by,
            joined_at=joined_at,
        )
        self._session.add(member)
        await self._session.flush()
        return member

    async def get_by_id_for_user(
        self,
        *,
        organisation_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> tuple[Organisation, OrganisationMember] | None:
        """Fetch an active organisation only if user_id holds active membership."""
        stmt = (
            select(Organisation, OrganisationMember)
            .join(
                OrganisationMember,
                OrganisationMember.organisation_id == Organisation.id,
            )
            .where(
                Organisation.id == organisation_id,
                Organisation.deleted_at.is_(None),
                Organisation.status != OrganisationStatus.DELETED.value,
                OrganisationMember.user_id == user_id,
                OrganisationMember.membership_status == MembershipStatus.ACTIVE.value,
            )
        )
        result = await self._session.execute(stmt)
        row = result.one_or_none()
        if row is None:
            return None
        return (row[0], row[1])

    async def list_for_user(
        self,
        user_id: uuid.UUID,
        *,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[tuple[Organisation, OrganisationMember]], int]:
        """List active organisations for user_id with deterministic order and total count."""
        base_filter = (
            Organisation.deleted_at.is_(None),
            Organisation.status != OrganisationStatus.DELETED.value,
            OrganisationMember.user_id == user_id,
            OrganisationMember.membership_status == MembershipStatus.ACTIVE.value,
        )

        count_stmt = (
            select(func.count(Organisation.id))
            .select_from(Organisation)
            .join(
                OrganisationMember,
                OrganisationMember.organisation_id == Organisation.id,
            )
            .where(*base_filter)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(Organisation, OrganisationMember)
            .join(
                OrganisationMember,
                OrganisationMember.organisation_id == Organisation.id,
            )
            .where(*base_filter)
            .order_by(Organisation.created_at.asc(), Organisation.id.asc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).all()
        return ([(row[0], row[1]) for row in rows], total)

    async def get_membership(
        self,
        *,
        organisation_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> OrganisationMember | None:
        """Fetch active membership record for authorization checks."""
        stmt = select(OrganisationMember).where(
            OrganisationMember.organisation_id == organisation_id,
            OrganisationMember.user_id == user_id,
            OrganisationMember.membership_status == MembershipStatus.ACTIVE.value,
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()
