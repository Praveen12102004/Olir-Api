"""Service layer and cross-module contracts for multi-tenant organisations."""

import secrets
import uuid
from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ForbiddenError, NotFoundError
from app.modules.organisations.constants import MembershipStatus, OrganisationType
from app.modules.organisations.models import Organisation, OrganisationMember
from app.modules.organisations.repository import OrganisationRepository
from app.modules.organisations.schemas import (
    OrganisationDetailResponse,
    OrganisationSummaryResponse,
)
from app.shared.pagination import PaginatedResponse, PaginationParams
from app.shared.permissions import OrganisationRole, has_minimum_role
from app.shared.validators import slugify_workspace_name


class OrganisationService:
    """Business logic and tenant authorization guards for workspaces."""

    @staticmethod
    def to_summary_dto(
        organisation: Organisation,
        member: OrganisationMember,
    ) -> OrganisationSummaryResponse:
        return OrganisationSummaryResponse(
            id=organisation.id,
            name=organisation.name,
            slug=organisation.slug,
            organisation_type=organisation.organisation_type,
            status=organisation.status,
            role=member.role,
            joined_at=member.joined_at,
            created_at=organisation.created_at,
        )

    @staticmethod
    def to_detail_dto(
        organisation: Organisation,
        member: OrganisationMember,
    ) -> OrganisationDetailResponse:
        return OrganisationDetailResponse(
            id=organisation.id,
            name=organisation.name,
            slug=organisation.slug,
            organisation_type=organisation.organisation_type,
            status=organisation.status,
            role=member.role,
            joined_at=member.joined_at,
            created_at=organisation.created_at,
            created_by=organisation.created_by,
            settings=dict(organisation.settings),
            updated_at=organisation.updated_at,
        )

    async def create_personal_organisation(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        display_name: str,
        joined_at: datetime | None = None,
    ) -> OrganisationSummaryResponse:
        """Create default personal workspace and owner membership in caller's transaction."""
        repo = OrganisationRepository(session)
        clean_name = display_name.strip() or "Personal"
        workspace_name = f"{clean_name[:100]}'s Workspace"

        last_error: IntegrityError | None = None
        for _ in range(3):
            suffix = secrets.token_hex(3)
            slug = slugify_workspace_name(clean_name, suffix=suffix)
            try:
                async with session.begin_nested():
                    org = await repo.create_organisation(
                        name=workspace_name,
                        slug=slug,
                        organisation_type=OrganisationType.PERSONAL.value,
                        created_by=user_id,
                    )
                    member = await repo.add_member(
                        organisation_id=org.id,
                        user_id=user_id,
                        role=OrganisationRole.OWNER.value,
                        membership_status=MembershipStatus.ACTIVE.value,
                        joined_at=joined_at or datetime.now(UTC),
                    )
                return self.to_summary_dto(org, member)
            except IntegrityError as exc:
                last_error = exc
                # Retry only on rare slug collisions; bubble up personal-per-user errors.
                if "uq_organisations_slug_active" not in str(exc):
                    raise

        if last_error is not None:
            raise last_error
        raise RuntimeError("Failed to allocate unique personal workspace slug.")

    async def list_user_organisations(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        pagination: PaginationParams | None = None,
    ) -> PaginatedResponse[OrganisationSummaryResponse]:
        """List organisations where user_id holds active membership."""
        params = pagination or PaginationParams()
        repo = OrganisationRepository(session)
        rows, total = await repo.list_for_user(
            user_id,
            limit=params.limit,
            offset=params.offset,
        )
        return PaginatedResponse(
            items=[self.to_summary_dto(org, member) for org, member in rows],
            total=total,
            limit=params.limit,
            offset=params.offset,
        )

    async def get_user_organisation(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
    ) -> OrganisationDetailResponse:
        """Fetch organisation details strictly if user_id holds active membership."""
        repo = OrganisationRepository(session)
        found = await repo.get_by_id_for_user(organisation_id=organisation_id, user_id=user_id)
        if found is None:
            raise NotFoundError("Organisation not found.", code="ORGANISATION_NOT_FOUND")
        org, member = found
        return self.to_detail_dto(org, member)

    async def require_membership(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        organisation_id: uuid.UUID,
        minimum_role: OrganisationRole = OrganisationRole.VIEWER,
    ) -> OrganisationMember:
        """Reusable tenant authorization guard for future domain modules."""
        repo = OrganisationRepository(session)
        member = await repo.get_membership(organisation_id=organisation_id, user_id=user_id)
        if member is None:
            raise NotFoundError("Organisation not found.", code="ORGANISATION_NOT_FOUND")
        actual_role = OrganisationRole(member.role)
        if not has_minimum_role(actual_role, minimum_role):
            raise ForbiddenError(
                "Insufficient workspace permissions for this action.",
                code="ORGANISATION_PERMISSION_DENIED",
            )
        return member
