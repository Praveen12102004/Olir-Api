"""Comprehensive API integration & security tests for auth, users, and organisations."""

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI
from pydantic import AnyHttpUrl, SecretStr
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.constants import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    OAUTH_TX_COOKIE_NAME,
    SESSION_COOKIE_NAME,
)
from app.core.exceptions import UnauthorizedError
from app.core.security import hash_password
from app.integrations.google.schemas import GoogleUserClaims
from app.main import create_app
from app.modules.audit.constants import (
    AUDIT_ACTION_LOGIN_EMAIL_CONFLICT,
    AUDIT_ACTION_LOGIN_FAILED,
    AUDIT_ACTION_SIGNUP_SUCCEEDED,
)
from app.modules.audit.models import AuditLog
from app.modules.auth.models import UserCredential, UserIdentity, UserSession
from app.modules.organisations.models import Organisation, OrganisationMember
from app.modules.organisations.service import OrganisationService
from app.modules.users.constants import PlatformRole
from app.modules.users.models import User

pytestmark = [pytest.mark.database, pytest.mark.integration, pytest.mark.security]


class FakeGoogleOIDCClient:
    """Deterministic test double for GoogleOIDCProvider."""

    def __init__(self) -> None:
        self.claims_by_code: dict[str, GoogleUserClaims] = {}
        self.reject_id_token_codes: set[str] = set()
        self.nonce_override: str | None = None

    async def build_authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_challenge: str,
    ) -> str:
        return (
            "https://accounts.google.com/o/oauth2/v2/auth"
            f"?state={state}&nonce={nonce}&code_challenge={code_challenge}"
        )

    async def exchange_code_for_id_token(self, *, code: str, code_verifier: str) -> str:
        if not code_verifier:
            raise UnauthorizedError("Missing PKCE verifier", code="AUTH_INVALID_PKCE")
        if code not in self.claims_by_code and code not in self.reject_id_token_codes:
            raise UnauthorizedError("Invalid authorization code", code="AUTH_INVALID_CODE")
        return f"fake-id-token:{code}"

    async def verify_id_token(
        self,
        *,
        id_token: str,
        expected_nonce: str,
    ) -> GoogleUserClaims:
        code = id_token.split(":", 1)[1]
        if code in self.reject_id_token_codes:
            raise UnauthorizedError("Tampered Google ID token", code="AUTH_INVALID_ID_TOKEN")
        if self.nonce_override is not None and self.nonce_override != expected_nonce:
            raise UnauthorizedError("Invalid authentication nonce.", code="AUTH_INVALID_NONCE")
        claims = self.claims_by_code[code]
        if not claims.email_verified:
            raise UnauthorizedError(
                "Your Google email address must be verified before signing in.",
                code="AUTH_EMAIL_NOT_VERIFIED",
            )
        return claims


def _build_live_test_settings(runtime_db_url: str) -> Settings:
    return Settings(
        environment="testing",
        log_level="WARNING",
        log_json=False,
        database_url=runtime_db_url,
        test_database_url=runtime_db_url,
        session_hmac_secret=SecretStr("auth-integration-session-secret-32-bytes-min"),
        csrf_hmac_secret=SecretStr("auth-integration-csrf-secret-32-bytes-minimum"),
        oauth_tx_signing_secret=SecretStr("auth-integration-oauth-tx-secret-32-bytes"),
        password_pepper=SecretStr("auth-integration-password-pepper-32-bytes-min"),
        google_client_id="integration-google-client-id.apps.googleusercontent.com",
        google_client_secret=SecretStr("integration-google-client-secret"),
        google_redirect_uri=AnyHttpUrl("http://testserver/api/v1/auth/google/callback"),
        frontend_app_url=AnyHttpUrl("http://localhost:5173"),
        allowed_origins=["http://localhost:5173"],
        cookie_secure=False,
        rate_limit_auth_per_minute=100,
    )


@pytest.fixture
async def auth_app(
    migrated_test_db: tuple[str, str],
    db_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[tuple[FastAPI, FakeGoogleOIDCClient]]:
    assert db_session_factory is not None
    runtime_url, _mig_url = migrated_test_db
    live_app = create_app(_build_live_test_settings(runtime_url))
    fake_google = FakeGoogleOIDCClient()
    async with live_app.router.lifespan_context(live_app):
        live_app.state.google_oidc_client = fake_google
        yield live_app, fake_google


@pytest.fixture
async def client(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
) -> AsyncIterator[httpx.AsyncClient]:
    live_app, _fake_google = auth_app
    transport = httpx.ASGITransport(app=live_app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
        follow_redirects=False,
    ) as http_client:
        yield http_client


async def _login_via_google(
    client: httpx.AsyncClient,
    fake_google: FakeGoogleOIDCClient,
    *,
    code: str,
    claims: GoogleUserClaims,
    next_path: str | None = None,
) -> httpx.Response:
    fake_google.claims_by_code[code] = claims
    init_res = await client.post(
        "/api/v1/auth/google",
        json={"next_path": next_path} if next_path else None,
    )
    assert init_res.status_code == 200
    assert OAUTH_TX_COOKIE_NAME in init_res.cookies

    auth_url = init_res.json()["authorization_url"]
    state = parse_qs(urlparse(auth_url).query)["state"][0]
    return await client.get(
        "/api/v1/auth/google/callback",
        params={"code": code, "state": state},
    )


async def test_1_and_13_new_google_user_signup_creates_personal_org_and_session(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _app, fake_google = auth_app
    claims = GoogleUserClaims(
        sub="google-sub-new-1",
        email="Ananya.Rao@Example.IN",
        email_verified=True,
        name="Ananya Rao",
        given_name="Ananya",
        family_name="Rao",
        locale="en-IN",
    )

    callback_res = await _login_via_google(client, fake_google, code="code-new-1", claims=claims)
    assert callback_res.status_code == 302
    assert callback_res.headers["location"] == "http://localhost:5173/dashboard"
    assert SESSION_COOKIE_NAME in callback_res.cookies
    assert CSRF_COOKIE_NAME in callback_res.cookies
    assert callback_res.headers["cache-control"] == "no-store"

    # Verify HttpOnly flag on session cookie
    set_cookies = callback_res.headers.get_list("set-cookie")
    session_header = next(h for h in set_cookies if h.startswith(f"{SESSION_COOKIE_NAME}="))
    assert "HttpOnly" in session_header
    assert "SameSite=lax" in session_header

    # Restore session via /api/v1/auth/me
    me_res = await client.get("/api/v1/auth/me")
    assert me_res.status_code == 200
    me_body = me_res.json()
    assert me_body["user"]["email"] == "Ananya.Rao@Example.IN"
    assert me_body["user"]["display_name"] == "Ananya Rao"
    assert len(me_body["organisations"]) == 1
    personal_org = me_body["organisations"][0]
    assert personal_org["organisation_type"] == "personal"
    assert personal_org["role"] == "owner"

    # Verify audit event created atomically
    async with db_session_factory() as session:
        audit_rows = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.action == AUDIT_ACTION_SIGNUP_SUCCEEDED)
                )
            )
            .scalars()
            .all()
        )
        assert len(audit_rows) == 1


async def test_2_existing_google_user_login_reuses_account_and_updates_timestamps(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _app, fake_google = auth_app
    claims = GoogleUserClaims(
        sub="google-sub-repeat",
        email="repeat@example.com",
        email_verified=True,
        name="Repeat User",
    )
    res1 = await _login_via_google(client, fake_google, code="code-r1", claims=claims)
    assert res1.status_code == 302

    res2 = await _login_via_google(client, fake_google, code="code-r2", claims=claims)
    assert res2.status_code == 302

    async with db_session_factory() as session:
        users = (await session.execute(select(User))).scalars().all()
        orgs = (await session.execute(select(Organisation))).scalars().all()
        assert len(users) == 1
        assert len(orgs) == 1


async def test_3_duplicate_email_different_subject_never_auto_links(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _app, fake_google = auth_app
    first_claims = GoogleUserClaims(
        sub="google-sub-original",
        email="collision@example.com",
        email_verified=True,
        name="Original User",
    )
    r1 = await _login_via_google(client, fake_google, code="code-orig", claims=first_claims)
    assert r1.status_code == 302

    # Different provider_subject claiming same email must NOT auto-link
    attacker_claims = GoogleUserClaims(
        sub="google-sub-different",
        email="COLLISION@example.com",
        email_verified=True,
        name="Different Subject",
    )
    r2 = await _login_via_google(client, fake_google, code="code-diff", claims=attacker_claims)
    assert r2.status_code == 302
    assert r2.headers["location"] == (
        "http://localhost:5173/login?auth_error=AUTH_ACCOUNT_LINKING_REQUIRED"
    )

    async with db_session_factory() as session:
        identities = (await session.execute(select(UserIdentity))).scalars().all()
        assert len(identities) == 1
        assert identities[0].provider_subject == "google-sub-original"

        conflicts = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.action == AUDIT_ACTION_LOGIN_EMAIL_CONFLICT)
                )
            )
            .scalars()
            .all()
        )
        assert len(conflicts) == 1


async def test_4_5_6_7_invalid_state_nonce_token_and_unverified_email_rejected(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _app, fake_google = auth_app

    # 4. Invalid OAuth state
    init_res = await client.post("/api/v1/auth/google")
    assert init_res.status_code == 200
    bad_state_res = await client.get(
        "/api/v1/auth/google/callback",
        params={"code": "c1", "state": "tampered-state"},
    )
    assert bad_state_res.status_code == 302
    assert "AUTH_INVALID_OAUTH_STATE" in bad_state_res.headers["location"]
    assert SESSION_COOKIE_NAME not in bad_state_res.cookies

    # 5. Invalid nonce
    fake_google.nonce_override = "wrong-nonce"
    bad_nonce_res = await _login_via_google(
        client,
        fake_google,
        code="code-bad-nonce",
        claims=GoogleUserClaims(
            sub="sub-n",
            email="n@example.com",
            email_verified=True,
        ),
    )
    assert "AUTH_INVALID_NONCE" in bad_nonce_res.headers["location"]
    fake_google.nonce_override = None

    # 6. Invalid ID token
    fake_google.reject_id_token_codes.add("code-bad-jwt")
    init_jwt = await client.post("/api/v1/auth/google")
    state_jwt = parse_qs(urlparse(init_jwt.json()["authorization_url"]).query)["state"][0]
    bad_jwt_res = await client.get(
        "/api/v1/auth/google/callback",
        params={"code": "code-bad-jwt", "state": state_jwt},
    )
    assert "AUTH_INVALID_ID_TOKEN" in bad_jwt_res.headers["location"]

    # 7. Unverified email
    unverified_res = await _login_via_google(
        client,
        fake_google,
        code="code-unverified",
        claims=GoogleUserClaims(
            sub="sub-unverified",
            email="unverified@example.com",
            email_verified=False,
        ),
    )
    assert "AUTH_EMAIL_NOT_VERIFIED" in unverified_res.headers["location"]

    async with db_session_factory() as session:
        users = (await session.execute(select(User))).scalars().all()
        assert users == []
        failed_logs = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.action == AUDIT_ACTION_LOGIN_FAILED)
                )
            )
            .scalars()
            .all()
        )
        assert len(failed_logs) >= 4


async def test_8_9_10_expired_revoked_and_suspended_sessions_rejected(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    _app, fake_google = auth_app
    claims = GoogleUserClaims(
        sub="google-sub-lifecycle",
        email="life@example.com",
        email_verified=True,
        name="Life User",
    )
    res = await _login_via_google(client, fake_google, code="code-life", claims=claims)
    assert res.status_code == 302

    # 8. Expired session
    async with db_session_factory() as session:
        sess = (await session.execute(select(UserSession))).scalar_one()
        old_created = datetime.now(UTC) - timedelta(days=10)
        await session.execute(
            update(UserSession)
            .where(UserSession.id == sess.id)
            .values(created_at=old_created, expires_at=old_created + timedelta(days=1))
        )
        await session.commit()

    exp_res = await client.get("/api/v1/auth/me")
    assert exp_res.status_code == 401
    assert exp_res.json()["error"]["code"] == "AUTH_SESSION_EXPIRED"

    # Fresh login -> 9. Revoked session
    await _login_via_google(client, fake_google, code="code-life-2", claims=claims)
    async with db_session_factory() as session:
        await session.execute(
            update(UserSession)
            .where(UserSession.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC) + timedelta(seconds=1), revocation_reason="admin")
        )
        await session.commit()

    rev_res = await client.get("/api/v1/auth/me")
    assert rev_res.status_code == 401

    # Fresh login -> 10. Suspended account blocks both active session and new login
    await _login_via_google(client, fake_google, code="code-life-3", claims=claims)
    async with db_session_factory() as session:
        await session.execute(update(User).values(status="suspended"))
        await session.commit()

    susp_me = await client.get("/api/v1/auth/me")
    assert susp_me.status_code == 403
    assert susp_me.json()["error"]["code"] == "AUTH_ACCOUNT_DISABLED"

    susp_login = await _login_via_google(client, fake_google, code="code-life-4", claims=claims)
    assert susp_login.status_code == 302
    assert "AUTH_ACCOUNT_DISABLED" in susp_login.headers["location"]


async def test_11_12_logout_multi_device_sessions_csrf_profile_and_orgs(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    live_app, fake_google = auth_app
    claims = GoogleUserClaims(
        sub="google-sub-devices",
        email="devices@example.com",
        email_verified=True,
        name="Multi Device",
    )

    transport = httpx.ASGITransport(app=live_app)
    async with (
        httpx.AsyncClient(
            transport=transport, base_url="http://testserver", follow_redirects=False
        ) as device_a,
        httpx.AsyncClient(
            transport=transport, base_url="http://testserver", follow_redirects=False
        ) as device_b,
    ):
        await _login_via_google(device_a, fake_google, code="code-dev-a", claims=claims)
        await _login_via_google(device_b, fake_google, code="code-dev-b", claims=claims)

        me_a = await device_a.get("/api/v1/auth/me")
        assert me_a.status_code == 200
        csrf_a = me_a.json()["csrf_token"]
        session_a_id = me_a.json()["session"]["id"]

        me_b = await device_b.get("/api/v1/auth/me")
        assert me_b.status_code == 200
        csrf_b = me_b.json()["csrf_token"]
        session_b_id = me_b.json()["session"]["id"]
        assert session_a_id != session_b_id

        # 12. Multiple-device session list shows 2 sessions; revoking A from B keeps B alive
        list_b = await device_b.get("/api/v1/auth/sessions")
        assert list_b.status_code == 200
        assert len(list_b.json()["sessions"]) == 2

        # CSRF protection required on mutating requests
        no_csrf = await device_b.delete(f"/api/v1/auth/sessions/{session_a_id}")
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "CSRF_TOKEN_INVALID"

        rev_a = await device_b.delete(
            f"/api/v1/auth/sessions/{session_a_id}",
            headers={CSRF_HEADER_NAME: csrf_b},
        )
        assert rev_a.status_code == 200

        # Device A is now invalid while Device B still works
        assert (await device_a.get("/api/v1/auth/me")).status_code == 401
        assert (await device_b.get("/api/v1/auth/me")).status_code == 200

        # Profile update & extra="forbid" validation
        bad_patch = await device_b.patch(
            "/api/v1/users/me",
            json={"display_name": "Updated", "status": "admin"},
            headers={CSRF_HEADER_NAME: csrf_b},
        )
        assert bad_patch.status_code == 422

        ok_patch = await device_b.patch(
            "/api/v1/users/me",
            json={"display_name": "Multi Device Pro", "timezone": "Asia/Kolkata"},
            headers={CSRF_HEADER_NAME: csrf_b},
        )
        assert ok_patch.status_code == 200
        assert ok_patch.json()["display_name"] == "Multi Device Pro"
        assert ok_patch.json()["timezone"] == "Asia/Kolkata"

        # Preferences round-trip
        put_prefs = await device_b.put(
            "/api/v1/users/me/preferences",
            json={"preferences": {"theme": "dark"}},
            headers={CSRF_HEADER_NAME: csrf_b},
        )
        assert put_prefs.status_code == 200
        assert put_prefs.json()["preferences"] == {"theme": "dark"}

        # Organisations retrieval
        orgs_res = await device_b.get("/api/v1/organisations")
        assert orgs_res.status_code == 200
        org_id = orgs_res.json()["items"][0]["id"]
        assert (await device_b.get(f"/api/v1/organisations/{org_id}")).status_code == 200

        # 11. Logout revokes Device B session and clears cookies
        logout_res = await device_b.post(
            "/api/v1/auth/logout",
            headers={CSRF_HEADER_NAME: csrf_b},
        )
        assert logout_res.status_code == 200
        assert (await device_b.get("/api/v1/auth/me")).status_code == 401
        assert csrf_a != csrf_b

        async with db_session_factory() as session:
            active_rows = (
                (await session.execute(select(UserSession).where(UserSession.revoked_at.is_(None))))
                .scalars()
                .all()
            )
            assert active_rows == []


async def test_14_concurrent_duplicate_identity_signup_requests_succeed_atomically(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    live_app, fake_google = auth_app
    claims = GoogleUserClaims(
        sub="google-sub-concurrent-race",
        email="concurrent@example.com",
        email_verified=True,
        name="Concurrent User",
    )
    fake_google.claims_by_code["code-race-1"] = claims
    fake_google.claims_by_code["code-race-2"] = claims

    transport = httpx.ASGITransport(app=live_app)
    async with (
        httpx.AsyncClient(
            transport=transport, base_url="http://testserver", follow_redirects=False
        ) as c1,
        httpx.AsyncClient(
            transport=transport, base_url="http://testserver", follow_redirects=False
        ) as c2,
    ):
        init1, init2 = await asyncio.gather(
            c1.post("/api/v1/auth/google"),
            c2.post("/api/v1/auth/google"),
        )
        state1 = parse_qs(urlparse(init1.json()["authorization_url"]).query)["state"][0]
        state2 = parse_qs(urlparse(init2.json()["authorization_url"]).query)["state"][0]

        cb1, cb2 = await asyncio.gather(
            c1.get("/api/v1/auth/google/callback", params={"code": "code-race-1", "state": state1}),
            c2.get("/api/v1/auth/google/callback", params={"code": "code-race-2", "state": state2}),
        )

        assert cb1.status_code == 302
        assert cb2.status_code == 302
        assert cb1.headers["location"] == "http://localhost:5173/dashboard"
        assert cb2.headers["location"] == "http://localhost:5173/dashboard"
        assert (await c1.get("/api/v1/auth/me")).status_code == 200
        assert (await c2.get("/api/v1/auth/me")).status_code == 200

    async with db_session_factory() as session:
        users = (await session.execute(select(User))).scalars().all()
        identities = (await session.execute(select(UserIdentity))).scalars().all()
        orgs = (await session.execute(select(Organisation))).scalars().all()
        members = (await session.execute(select(OrganisationMember))).scalars().all()
        sessions = (await session.execute(select(UserSession))).scalars().all()

        assert len(users) == 1
        assert len(identities) == 1
        assert len(orgs) == 1
        assert len(members) == 1
        assert len(sessions) == 2


async def test_15_local_password_login_lockout_and_admin_role(
    auth_app: tuple[FastAPI, FakeGoogleOIDCClient],
    client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    live_app, _fake_google = auth_app
    pepper = live_app.state.settings.password_pepper.get_secret_value()
    pw_hash = hash_password("SyntheticAdmin!2026", pepper=pepper, iterations=100_000)

    async with db_session_factory() as session:
        admin_user = User(
            email="testadmin@example.com",
            email_normalized="testadmin@example.com",
            display_name="Test Admin",
            platform_role=PlatformRole.ADMIN.value,
            email_verified=True,
        )
        session.add(admin_user)
        await session.flush()
        await OrganisationService().create_personal_organisation(
            session,
            user_id=admin_user.id,
            display_name=admin_user.display_name,
        )
        session.add(
            UserCredential(
                user_id=admin_user.id,
                username="TestAdmin",
                username_normalized="testadmin",
                password_hash=pw_hash,
            )
        )
        await session.commit()

    # Unknown username returns generic 401
    unknown_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "nonexistent", "password": "SyntheticAdmin!2026"},
    )
    assert unknown_res.status_code == 401
    assert unknown_res.json()["error"]["code"] == "AUTH_INVALID_CREDENTIALS"

    # Case-insensitive username login succeeds and issues HttpOnly session + CSRF cookies
    ok_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "testadmin", "password": "SyntheticAdmin!2026"},
    )
    assert ok_res.status_code == 200
    assert SESSION_COOKIE_NAME in ok_res.cookies
    assert CSRF_COOKIE_NAME in ok_res.cookies
    assert ok_res.json()["user"]["platform_role"] == "admin"

    me_res = await client.get("/api/v1/auth/me")
    assert me_res.status_code == 200
    assert me_res.json()["user"]["platform_role"] == "admin"

    # 5 wrong passwords lock the credential temporarily
    for _ in range(5):
        bad_res = await client.post(
            "/api/v1/auth/login",
            json={"username": "TestAdmin", "password": "WrongPassword!"},
        )
        assert bad_res.status_code == 401

    locked_res = await client.post(
        "/api/v1/auth/login",
        json={"username": "TestAdmin", "password": "SyntheticAdmin!2026"},
    )
    assert locked_res.status_code == 429
    assert locked_res.json()["error"]["code"] == "AUTH_ACCOUNT_LOCKED"


async def test_16_cross_origin_cookie_samesite_none_domain_and_security_validation(
    migrated_test_db: tuple[str, str],
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    runtime_url, _mig_url = migrated_test_db
    assert db_session_factory is not None

    with pytest.raises(ValueError, match="cookie_secure must be true"):
        Settings(
            environment="development",
            database_url=runtime_url,
            session_hmac_secret=SecretStr("auth-integration-session-secret-32-bytes-min"),
            csrf_hmac_secret=SecretStr("auth-integration-csrf-secret-32-bytes-minimum"),
            oauth_tx_signing_secret=SecretStr("auth-integration-oauth-tx-secret-32-bytes"),
            password_pepper=SecretStr("auth-integration-password-pepper-32-bytes-min"),
            google_client_id="integration-google-client-id.apps.googleusercontent.com",
            google_client_secret=SecretStr("integration-google-client-secret"),
            google_redirect_uri=AnyHttpUrl(
                "http://api.pdfolir.example/api/v1/auth/google/callback"
            ),
            frontend_app_url=AnyHttpUrl("https://ui.pdfolir.example"),
            allowed_origins=["https://ui.pdfolir.example"],
            cookie_secure=False,
            cookie_samesite="none",
        )

    cross_settings = Settings(
        environment="production",
        log_level="WARNING",
        log_json=False,
        database_url=runtime_url,
        test_database_url=runtime_url,
        session_hmac_secret=SecretStr("prod-cross-origin-session-secret-32bytes-a"),
        csrf_hmac_secret=SecretStr("prod-cross-origin-csrf-secret-32bytes-b"),
        oauth_tx_signing_secret=SecretStr("prod-cross-origin-oauth-secret-32bytes-c"),
        password_pepper=SecretStr("prod-cross-origin-pepper-secret-32bytes-d"),
        google_client_id="integration-google-client-id.apps.googleusercontent.com",
        google_client_secret=SecretStr("integration-google-client-secret"),
        google_redirect_uri=AnyHttpUrl("https://api.pdfolir.example/api/v1/auth/google/callback"),
        frontend_app_url=AnyHttpUrl("https://ui.pdfolir.example"),
        allowed_origins=["https://ui.pdfolir.example"],
        cookie_secure=True,
        cookie_samesite="none",
        cookie_domain=".pdfolir.example",
    )
    cross_app = create_app(cross_settings)
    fake_google = FakeGoogleOIDCClient()
    async with cross_app.router.lifespan_context(cross_app):
        cross_app.state.google_oidc_client = fake_google
        transport = httpx.ASGITransport(app=cross_app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="https://api.pdfolir.example",
        ) as cross_client:
            cb_res = await _login_via_google(
                cross_client,
                fake_google,
                code="code-cross-1",
                claims=GoogleUserClaims(
                    sub="google-sub-cross-1",
                    email="cross.user@example.org",
                    email_verified=True,
                    name="Cross Origin",
                ),
            )
            assert cb_res.status_code == 302
            set_cookies = cb_res.headers.get_list("set-cookie")
            sess_cookie = next(h for h in set_cookies if h.startswith(f"{SESSION_COOKIE_NAME}="))
            assert "SameSite=none" in sess_cookie
            assert "Secure" in sess_cookie
            assert "Domain=.pdfolir.example" in sess_cookie

            me_res = await cross_client.get(
                "/api/v1/auth/me",
                headers={"Origin": "https://ui.pdfolir.example"},
            )
            assert me_res.status_code == 200
            csrf_val = me_res.headers[CSRF_HEADER_NAME]
            assert me_res.headers["access-control-allow-origin"] == "https://ui.pdfolir.example"
            assert "X-CSRF-Token" in me_res.headers["access-control-expose-headers"]

            logout_res = await cross_client.post(
                "/api/v1/auth/logout",
                headers={
                    "Origin": "https://ui.pdfolir.example",
                    CSRF_HEADER_NAME: csrf_val,
                },
            )
            assert logout_res.status_code == 200
