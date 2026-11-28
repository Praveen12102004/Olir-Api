"""Shared pytest fixtures for backend unit, database, integration, and security tests."""

import os
import subprocess
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from app.core.config import Settings, get_settings
from app.main import create_app
from fastapi import FastAPI
from pydantic import AnyHttpUrl, SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

BACKEND_ROOT = Path(__file__).resolve().parent


def _resolve_test_db_urls() -> tuple[str, str]:
    """Load isolated test DB URLs and guard against ever touching the dev 'PDF' database."""
    get_settings.cache_clear()
    settings = get_settings()
    app_url = settings.test_database_url or ""
    mig_url = settings.test_database_migration_url or app_url

    if not app_url:
        pytest.fail("TEST_DATABASE_URL must be configured to run database tests.")

    db_name = app_url.rsplit("/", 1)[-1].split("?", 1)[0]
    if db_name == "PDF" or not db_name.endswith("_test"):
        pytest.fail(f"Refusing to run automated DB tests against non-test database '{db_name}'.")
    return app_url, mig_url


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Provide isolated test settings without depending on real OAuth secrets."""
    return Settings(
        environment="testing",
        log_level="WARNING",
        log_json=False,
        database_url="postgresql+asyncpg://test_user:test_pass@127.0.0.1:5433/PDF_test",
        test_database_url="postgresql+asyncpg://test_user:test_pass@127.0.0.1:5433/PDF_test",
        session_hmac_secret=SecretStr("unit-test-session-hmac-secret-at-least-32-bytes"),
        csrf_hmac_secret=SecretStr("unit-test-csrf-hmac-secret-at-least-32-bytes-long"),
        oauth_tx_signing_secret=SecretStr("unit-test-oauth-tx-signing-secret-32-bytes"),
        password_pepper=SecretStr("unit-test-password-pepper-at-least-32-bytes-long"),
        google_client_id="unit-test-google-client-id.apps.googleusercontent.com",
        google_client_secret=SecretStr("unit-test-google-client-secret"),
        google_redirect_uri=AnyHttpUrl("http://127.0.0.1:8000/api/v1/auth/google/callback"),
        frontend_app_url=AnyHttpUrl("http://localhost:5173"),
        allowed_origins=["http://localhost:5173"],
        cookie_secure=False,
        rate_limit_auth_per_minute=20,
        local_storage_root=str(tmp_path / "storage"),
    )


@pytest.fixture
def app(test_settings: Settings) -> FastAPI:
    """Construct FastAPI application configured for testing."""
    return create_app(test_settings)


@pytest.fixture
async def async_client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """HTTPX async test client bound to FastAPI ASGI app."""
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield client


@pytest.fixture(scope="session")
def test_db_urls() -> tuple[str, str]:
    """Return validated (runtime_url, migration_url) targeting PDF_test."""
    return _resolve_test_db_urls()


@pytest.fixture(scope="session")
def migrated_test_db(test_db_urls: tuple[str, str]) -> Iterator[tuple[str, str]]:
    """Run Alembic migrations to head on PDF_test once per test session."""
    _app_url, mig_url = test_db_urls
    alembic_exe = Path(sys.executable).parent / "alembic.exe"
    if not alembic_exe.exists():
        alembic_exe = Path(sys.executable).parent / "alembic"

    env = os.environ.copy()
    env["DATABASE_MIGRATION_URL"] = mig_url
    env["DATABASE_URL"] = mig_url

    result = subprocess.run(  # noqa: S603
        [str(alembic_exe), "upgrade", "head"],
        cwd=str(BACKEND_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.fail(f"Alembic upgrade head failed on PDF_test:\n{result.stderr}")

    yield test_db_urls


@pytest.fixture
async def db_admin_engine(
    migrated_test_db: tuple[str, str],
) -> AsyncIterator[AsyncEngine]:
    """Migrator engine used strictly for per-test cleanup truncation."""
    _app_url, mig_url = migrated_test_db
    engine = create_async_engine(mig_url, poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def db_session_factory(
    migrated_test_db: tuple[str, str],
    db_admin_engine: AsyncEngine,
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Provide least-privilege runtime session factory and wipe test data before/after test."""
    app_url, _mig_url = migrated_test_db

    async def _truncate_all() -> None:
        async with db_admin_engine.begin() as conn:
            await conn.execute(
                text(
                    "TRUNCATE TABLE "
                    "app.processing_errors, "
                    "app.processing_outputs, "
                    "app.processing_job_events, "
                    "app.processing_jobs, "
                    "app.document_access_logs, "
                    "app.document_metadata, "
                    "app.document_versions, "
                    "app.documents, "
                    "app.audit_logs, "
                    "app.organisation_members, "
                    "app.organisations, "
                    "app.user_preferences, "
                    "app.user_sessions, "
                    "app.user_credentials, "
                    "app.user_identities, "
                    "app.users "
                    "RESTART IDENTITY CASCADE"
                )
            )

    await _truncate_all()
    runtime_engine = create_async_engine(app_url, poolclass=NullPool)
    factory = async_sessionmaker(
        bind=runtime_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    try:
        yield factory
    finally:
        await runtime_engine.dispose()
        await _truncate_all()


@pytest.fixture
async def db_session(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Provide scoped least-privilege AsyncSession connected to PDF_test."""
    async with db_session_factory() as session:
        yield session
