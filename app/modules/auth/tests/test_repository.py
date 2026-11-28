"""Repository integration tests for app.modules.auth against PDF_test."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.constants import IdentityProvider, SessionRevocationReason
from app.modules.auth.repository import AuthRepository
from app.modules.users.repository import UserRepository

pytestmark = [pytest.mark.database, pytest.mark.integration]


async def test_auth_repository_identities_and_multi_device_sessions(
    db_session: AsyncSession,
) -> None:
    user_repo = UserRepository(db_session)
    auth_repo = AuthRepository(db_session)

    user1 = await user_repo.create_user(
        email="dev1@example.com",
        email_normalized="dev1@example.com",
        display_name="Dev One",
        email_verified=True,
    )
    user2 = await user_repo.create_user(
        email="dev2@example.com",
        email_normalized="dev2@example.com",
        display_name="Dev Two",
        email_verified=True,
    )
    user1_id = user1.id
    user2_id = user2.id

    identity = await auth_repo.create_identity(
        user_id=user1_id,
        provider=IdentityProvider.GOOGLE.value,
        provider_subject="google-sub-123",
        provider_email="dev1@example.com",
        provider_email_verified=True,
    )
    assert identity.provider_subject == "google-sub-123"
    await db_session.commit()

    # Duplicate (provider, provider_subject) fails cleanly
    with pytest.raises(IntegrityError):
        await auth_repo.create_identity(
            user_id=user2_id,
            provider=IdentityProvider.GOOGLE.value,
            provider_subject="google-sub-123",
            provider_email="dev2@example.com",
            provider_email_verified=True,
        )
    await db_session.rollback()

    now = datetime.now(UTC)
    s1 = await auth_repo.create_session(
        user_id=user1_id,
        token_hash="1" * 64,
        expires_at=now + timedelta(days=7),
        ip_address="127.0.0.1",
        user_agent="BrowserA",
    )
    s2 = await auth_repo.create_session(
        user_id=user1_id,
        token_hash="2" * 64,
        expires_at=now + timedelta(days=7),
        ip_address="127.0.0.2",
        user_agent="BrowserB",
    )
    await db_session.commit()

    active = await auth_repo.list_active_sessions_for_user(user_id=user1_id, now=now)
    assert {s.id for s in active} == {s1.id, s2.id}

    # Cross-user revocation attempt must not succeed
    revoked_wrong_user = await auth_repo.revoke_session(
        session_id=s1.id,
        user_id=user2_id,
        revoked_at=now,
        reason=SessionRevocationReason.USER_REVOKED.value,
    )
    assert revoked_wrong_user is False

    # Revoking s1 leaves s2 active
    assert (
        await auth_repo.revoke_session(
            session_id=s1.id,
            user_id=user1_id,
            revoked_at=now,
            reason=SessionRevocationReason.LOGOUT.value,
        )
        is True
    )
    await db_session.commit()

    assert await auth_repo.get_active_session_by_token_hash("1" * 64, now=now) is None
    assert await auth_repo.get_active_session_by_token_hash("2" * 64, now=now) is not None

    revoked_count = await auth_repo.revoke_all_user_sessions(
        user_id=user1_id,
        revoked_at=now,
        reason=SessionRevocationReason.ACCOUNT_SUSPENDED.value,
    )
    assert revoked_count == 1
    await db_session.commit()
    assert await auth_repo.get_active_session_by_token_hash("2" * 64, now=now) is None
