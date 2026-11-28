"""Repository integration tests for app.modules.audit against PDF_test."""

from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.audit.constants import (
    AUDIT_ACTION_LOGIN_SUCCEEDED,
    AUDIT_ACTION_SIGNUP_SUCCEEDED,
)
from app.modules.audit.repository import AuditRepository
from app.modules.organisations.constants import OrganisationType
from app.modules.organisations.repository import OrganisationRepository
from app.modules.users.repository import UserRepository

pytestmark = [pytest.mark.database, pytest.mark.integration]


async def test_audit_repository_creates_and_scopes_events_by_organisation(
    db_session: AsyncSession,
) -> None:
    user_repo = UserRepository(db_session)
    org_repo = OrganisationRepository(db_session)
    audit_repo = AuditRepository(db_session)

    user = await user_repo.create_user(
        email="audit@example.com",
        email_normalized="audit@example.com",
        display_name="Audit User",
        email_verified=True,
    )
    org_a = await org_repo.create_organisation(
        name="Org A",
        slug="org-a",
        organisation_type=OrganisationType.PERSONAL.value,
        created_by=user.id,
    )
    org_b = await org_repo.create_organisation(
        name="Org B",
        slug="org-b",
        organisation_type=OrganisationType.BUSINESS.value,
        created_by=user.id,
    )

    await audit_repo.create_event(
        organisation_id=org_a.id,
        actor_user_id=user.id,
        action=AUDIT_ACTION_SIGNUP_SUCCEEDED,
        resource_type="user",
        resource_id=user.id,
        request_id="req-1",
        ip_address="127.0.0.1",
        metadata={"provider": "google", "created_at_hint": datetime.now(UTC).isoformat()},
    )
    await audit_repo.create_event(
        organisation_id=org_b.id,
        actor_user_id=user.id,
        action=AUDIT_ACTION_LOGIN_SUCCEEDED,
        resource_type="user_session",
        metadata={"provider": "google"},
    )
    await db_session.commit()

    org_a_logs = await audit_repo.list_for_organisation(org_a.id)
    assert len(org_a_logs) == 1
    assert org_a_logs[0].action == AUDIT_ACTION_SIGNUP_SUCCEEDED
    assert org_a_logs[0].metadata_["provider"] == "google"
