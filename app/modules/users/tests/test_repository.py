"""Repository integration tests for app.modules.users against PDF_test."""

from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.users.repository import UserRepository

pytestmark = [pytest.mark.database, pytest.mark.integration]


async def test_user_repository_crud_and_preferences(db_session: AsyncSession) -> None:
    repo = UserRepository(db_session)
    user = await repo.create_user(
        email="Priya@Example.in",
        email_normalized="priya@example.in",
        display_name="Priya Sharma",
        given_name="Priya",
        family_name="Sharma",
        locale="en-IN",
        timezone="Asia/Kolkata",
        email_verified=True,
    )
    await repo.create_default_preferences(user_id=user.id, preferences={"density": "comfortable"})
    await db_session.commit()

    fetched = await repo.get_by_id(user.id)
    assert fetched is not None
    assert fetched.locale == "en-IN"
    assert fetched.timezone == "Asia/Kolkata"

    by_email = await repo.get_active_by_normalized_email("priya@example.in")
    assert by_email is not None
    assert by_email.id == user.id

    updated = await repo.update_profile(
        user.id,
        display_name="Priya S.",
        timezone="UTC",
    )
    assert updated is not None
    assert updated.display_name == "Priya S."
    assert updated.timezone == "UTC"

    login_time = datetime.now(UTC)
    await repo.update_last_login(user.id, login_time)

    prefs = await repo.upsert_preferences(user.id, {"density": "compact", "sidebar": True})
    assert prefs.preferences == {"density": "compact", "sidebar": True}
    await db_session.commit()

    stored_prefs = await repo.get_preferences(user.id)
    assert stored_prefs is not None
    assert stored_prefs.preferences["density"] == "compact"
