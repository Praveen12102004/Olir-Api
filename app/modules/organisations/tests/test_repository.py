"""Repository integration tests for app.modules.organisations against PDF_test."""

from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.organisations.constants import OrganisationType
from app.modules.organisations.repository import OrganisationRepository
from app.modules.users.repository import UserRepository
from app.shared.permissions import OrganisationRole

pytestmark = [pytest.mark.database, pytest.mark.integration]


async def test_organisation_repository_enforces_tenant_membership_boundary(
    db_session: AsyncSession,
) -> None:
    user_repo = UserRepository(db_session)
    org_repo = OrganisationRepository(db_session)

    owner = await user_repo.create_user(
        email="owner@example.com",
        email_normalized="owner@example.com",
        display_name="Owner User",
        email_verified=True,
    )
    outsider = await user_repo.create_user(
        email="outsider@example.com",
        email_normalized="outsider@example.com",
        display_name="Outsider User",
        email_verified=True,
    )

    personal = await org_repo.create_organisation(
        name="Owner's Workspace",
        slug="owner-workspace",
        organisation_type=OrganisationType.PERSONAL.value,
        created_by=owner.id,
    )
    await org_repo.add_member(
        organisation_id=personal.id,
        user_id=owner.id,
        role=OrganisationRole.OWNER.value,
        joined_at=datetime.now(UTC),
    )

    business = await org_repo.create_organisation(
        name="Acme Docs",
        slug="acme-docs",
        organisation_type=OrganisationType.BUSINESS.value,
        created_by=owner.id,
    )
    await org_repo.add_member(
        organisation_id=business.id,
        user_id=owner.id,
        role=OrganisationRole.OWNER.value,
        joined_at=datetime.now(UTC),
    )
    await db_session.commit()

    # Owner accesses both organisations
    items, total = await org_repo.list_for_user(owner.id, limit=10, offset=0)
    assert total == 2
    assert len(items) == 2

    # Outsider gets zero access (IDOR / tenant isolation)
    assert (
        await org_repo.get_by_id_for_user(organisation_id=business.id, user_id=outsider.id) is None
    )
    outsider_items, outsider_total = await org_repo.list_for_user(outsider.id)
    assert outsider_total == 0
    assert outsider_items == []

    # Owner gets organisation + membership in a single join
    found = await org_repo.get_by_id_for_user(organisation_id=business.id, user_id=owner.id)
    assert found is not None
    found_org, found_member = found
    assert found_org.slug == "acme-docs"
    assert found_member.role == OrganisationRole.OWNER.value
