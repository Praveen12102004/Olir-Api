"""Database schema, constraint, trigger, privilege, and migration tests on PDF_test."""

import asyncio
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from app.core.config import Settings
from app.main import create_app
from app.modules.audit.models import AuditLog
from app.modules.auth.models import UserIdentity, UserSession
from app.modules.organisations.models import Organisation, OrganisationMember
from app.modules.users.models import User, UserPreference
from pydantic import AnyHttpUrl, SecretStr
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [pytest.mark.database, pytest.mark.integration]

BACKEND_ROOT = Path(__file__).resolve().parents[2]


def test_alembic_upgrade_downgrade_roundtrip_on_test_db(
    migrated_test_db: tuple[str, str],
) -> None:
    """Verify Alembic downgrade base cleanly removes app tables and upgrade head restores them."""
    _app_url, mig_url = migrated_test_db
    alembic_exe = Path(sys.executable).parent / "alembic.exe"
    if not alembic_exe.exists():
        alembic_exe = Path(sys.executable).parent / "alembic"

    env = os.environ.copy()
    env["DATABASE_MIGRATION_URL"] = mig_url
    env["DATABASE_URL"] = mig_url

    down = subprocess.run(  # noqa: S603
        [str(alembic_exe), "downgrade", "base"],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert down.returncode == 0, down.stderr

    up = subprocess.run(  # noqa: S603
        [str(alembic_exe), "upgrade", "head"],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert up.returncode == 0, up.stderr


async def test_health_ready_returns_200_against_real_postgres(
    migrated_test_db: tuple[str, str],
) -> None:
    """Verify /health/ready connects to real PostgreSQL PDF_test using runtime role."""
    app_url, _mig_url = migrated_test_db
    settings = Settings(
        environment="testing",
        log_level="WARNING",
        log_json=False,
        database_url=app_url,
        test_database_url=app_url,
        session_hmac_secret=SecretStr("integration-test-session-secret-32-bytes-min"),
        csrf_hmac_secret=SecretStr("integration-test-csrf-secret-32-bytes-minimum"),
        oauth_tx_signing_secret=SecretStr("integration-test-oauth-tx-secret-32-bytes"),
        password_pepper=SecretStr("integration-test-password-pepper-32-bytes-min"),
        google_client_id="test-client-id",
        google_client_secret=SecretStr("test-client-secret"),
        google_redirect_uri=AnyHttpUrl("http://127.0.0.1:8000/api/v1/auth/google/callback"),
        frontend_app_url=AnyHttpUrl("http://localhost:5173"),
        allowed_origins=["http://localhost:5173"],
        cookie_secure=False,
    )
    live_app = create_app(settings)
    async with live_app.router.lifespan_context(live_app):
        transport = httpx.ASGITransport(app=live_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            res = await client.get("/health/ready")
            assert res.status_code == 200
            assert res.json() == {"status": "ready", "checks": {"database": "ok"}}


async def test_least_privilege_app_role_cannot_update_or_delete_audit_logs(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Verify runtime DB role pdf_platform_app can append audit logs but cannot alter/delete."""
    async with db_session_factory() as session:
        current_role = (await session.execute(text("SELECT current_user"))).scalar_one()
        log_entry = AuditLog(
            action="auth.login.succeeded",
            resource_type="user",
            metadata_={"provider": "google"},
        )
        session.add(log_entry)
        await session.commit()
        entry_id = log_entry.id

    if current_role != "pdf_platform_app":
        pytest.skip("Least-privilege role check applies when connected as pdf_platform_app.")

    async with db_session_factory() as session:
        with pytest.raises(ProgrammingError):
            await session.execute(
                update(AuditLog).where(AuditLog.id == entry_id).values(action="tampered")
            )
        await session.rollback()

        with pytest.raises(ProgrammingError):
            await session.execute(delete(AuditLog).where(AuditLog.id == entry_id))
        await session.rollback()


async def test_updated_at_triggers_fire_across_committed_transactions(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Verify app.set_updated_at() trigger advances updated_at on UPDATE for all mutable tables."""
    async with db_session_factory() as session:
        user = User(
            email="Trigger@Example.com",
            email_normalized="trigger@example.com",
            display_name="Trigger User",
            email_verified=True,
        )
        session.add(user)
        await session.flush()

        prefs = UserPreference(user_id=user.id, preferences={"theme": "light"})
        org = Organisation(
            name="Trigger Org",
            slug="trigger-org",
            organisation_type="personal",
            created_by=user.id,
        )
        session.add_all([prefs, org])
        await session.flush()

        member = OrganisationMember(
            organisation_id=org.id,
            user_id=user.id,
            role="owner",
            membership_status="active",
            joined_at=datetime.now(UTC),
        )
        session.add(member)
        await session.commit()

        user_created_upd = user.updated_at
        prefs_created_upd = prefs.updated_at
        org_created_upd = org.updated_at
        member_created_upd = member.updated_at
        ids = (user.id, org.id, member.id)

    await asyncio.sleep(0.025)

    async with db_session_factory() as session:
        user_id, org_id, member_id = ids
        u_row = (await session.execute(select(User).where(User.id == user_id))).scalar_one()
        p_row = (
            await session.execute(select(UserPreference).where(UserPreference.user_id == user_id))
        ).scalar_one()
        o_row = (
            await session.execute(select(Organisation).where(Organisation.id == org_id))
        ).scalar_one()
        m_row = (
            await session.execute(
                select(OrganisationMember).where(OrganisationMember.id == member_id)
            )
        ).scalar_one()

        u_row.display_name = "Updated User"
        p_row.preferences = {"theme": "dark"}
        o_row.name = "Updated Org"
        m_row.role = "admin"
        await session.commit()

        await session.refresh(u_row)
        await session.refresh(p_row)
        await session.refresh(o_row)
        await session.refresh(m_row)

        assert u_row.updated_at > user_created_upd
        assert p_row.updated_at > prefs_created_upd
        assert o_row.updated_at > org_created_upd
        assert m_row.updated_at > member_created_upd


async def test_foreign_key_restrict_cascade_and_set_null_policies(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Verify RESTRICT on org creator, CASCADE on user dependents, SET NULL on audit_logs."""
    async with db_session_factory() as session:
        user = User(
            email="fk@example.com",
            email_normalized="fk@example.com",
            display_name="FK User",
            email_verified=True,
        )
        session.add(user)
        await session.flush()

        identity = UserIdentity(
            user_id=user.id,
            provider="google",
            provider_subject="sub-fk-1",
            provider_email="fk@example.com",
            provider_email_verified=True,
        )
        sess = UserSession(
            user_id=user.id,
            token_hash="a" * 64,
            expires_at=datetime.now(UTC) + timedelta(days=1),
        )
        org = Organisation(
            name="FK Org",
            slug="fk-org",
            organisation_type="personal",
            created_by=user.id,
        )
        session.add_all([identity, sess, org])
        await session.flush()

        audit = AuditLog(
            organisation_id=org.id,
            actor_user_id=user.id,
            action="auth.signup.succeeded",
            resource_type="user",
            resource_id=user.id,
        )
        session.add(audit)
        await session.commit()
        user_id, org_id, audit_id = user.id, org.id, audit.id

    # Deleting user while organisation exists must fail (ON DELETE RESTRICT)
    async with db_session_factory() as session:
        with pytest.raises(IntegrityError):
            await session.execute(delete(User).where(User.id == user_id))
        await session.rollback()

    # Delete organisation first, then deleting user cascades identities/sessions & nulls audit_logs
    async with db_session_factory() as session:
        await session.execute(delete(Organisation).where(Organisation.id == org_id))
        await session.execute(delete(User).where(User.id == user_id))
        await session.commit()

    async with db_session_factory() as session:
        assert (
            await session.execute(select(UserIdentity).where(UserIdentity.user_id == user_id))
        ).scalar_one_or_none() is None
        assert (
            await session.execute(select(UserSession).where(UserSession.user_id == user_id))
        ).scalar_one_or_none() is None
        audit_after = (
            await session.execute(select(AuditLog).where(AuditLog.id == audit_id))
        ).scalar_one()
        assert audit_after.actor_user_id is None
        assert audit_after.organisation_id is None


async def test_check_constraints_and_partial_unique_indexes(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Verify check constraints, active normalized email uniqueness, and soft-delete reuse."""
    async with db_session_factory() as session:
        # Invalid user status
        bad_user = User(
            email="x@example.com",
            email_normalized="x@example.com",
            display_name="Bad",
            status="banned",
        )
        session.add(bad_user)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()

        # Status deleted without deleted_at
        bad_deleted = User(
            email="x@example.com",
            email_normalized="x@example.com",
            display_name="Bad",
            status="deleted",
            deleted_at=None,
        )
        session.add(bad_deleted)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()

        # Valid user creation
        u1 = User(
            email="Alice@Example.com",
            email_normalized="alice@example.com",
            display_name="Alice",
        )
        session.add(u1)
        await session.commit()
        u1_id = u1.id

    # Duplicate active normalized email rejected
    async with db_session_factory() as session:
        u_dup = User(
            email="ALICE@example.com",
            email_normalized="alice@example.com",
            display_name="Alice 2",
        )
        session.add(u_dup)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()

        # Soft-delete u1, then registering alice@example.com again succeeds
        await session.execute(
            update(User)
            .where(User.id == u1_id)
            .values(status="deleted", deleted_at=datetime.now(UTC))
        )
        u2 = User(
            email="alice@example.com",
            email_normalized="alice@example.com",
            display_name="Alice Reborn",
        )
        session.add(u2)
        await session.flush()
        u2_id = u2.id

        # Second personal org for same active user rejected by unique partial index
        org1 = Organisation(
            name="Personal 1",
            slug="personal-1",
            organisation_type="personal",
            created_by=u2_id,
        )
        session.add(org1)
        await session.flush()

        org2 = Organisation(
            name="Personal 2",
            slug="personal-2",
            organisation_type="personal",
            created_by=u2_id,
        )
        session.add(org2)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()

        # Invalid session token_hash and role constraints rejected
        bad_session = UserSession(
            user_id=u1_id,
            token_hash="not-64-hex",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        session.add(bad_session)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()


async def test_transaction_rollback_leaves_zero_partial_signup_records(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Verify multi-table workflow rolls back atomically on failure."""
    with pytest.raises(RuntimeError, match="simulated failure"):
        async with db_session_factory() as session, session.begin():
            user = User(
                email="atomic@example.com",
                email_normalized="atomic@example.com",
                display_name="Atomic User",
                email_verified=True,
            )
            session.add(user)
            await session.flush()

            session.add(
                UserIdentity(
                    user_id=user.id,
                    provider="google",
                    provider_subject="sub-atomic",
                    provider_email="atomic@example.com",
                    provider_email_verified=True,
                )
            )
            session.add(UserPreference(user_id=user.id, preferences={}))
            await session.flush()
            raise RuntimeError("simulated failure")

    async with db_session_factory() as session:
        assert (
            await session.execute(select(User).where(User.email_normalized == "atomic@example.com"))
        ).scalar_one_or_none() is None
        assert (
            await session.execute(
                select(UserIdentity).where(UserIdentity.provider_subject == "sub-atomic")
            )
        ).scalar_one_or_none() is None
