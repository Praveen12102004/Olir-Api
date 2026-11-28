"""Security tests for crypto helpers, config invariants, log redaction, and validators."""

import logging
import time

import pytest
from app.core.config import Settings
from app.core.logging import SensitiveDataFilter, sanitize_log_value
from app.core.security import (
    OAuthTransactionPayload,
    compute_csrf_token,
    generate_opaque_token,
    generate_pkce_pair,
    hash_password,
    hash_session_token,
    sign_oauth_transaction,
    verify_csrf_token,
    verify_oauth_transaction,
    verify_password,
)
from app.shared.validators import (
    normalize_email,
    slugify_workspace_name,
    validate_safe_redirect_path,
)
from pydantic import AnyHttpUrl, SecretStr, ValidationError

pytestmark = pytest.mark.security


def test_session_token_hashing_is_deterministic_and_non_plaintext() -> None:
    raw = generate_opaque_token()
    secret = "test-hmac-secret-at-least-32-characters-long"
    digest_1 = hash_session_token(raw, secret)
    digest_2 = hash_session_token(raw, secret)

    assert len(digest_1) == 64
    assert digest_1 == digest_2
    assert raw not in digest_1


def test_csrf_token_is_bound_to_session_and_user() -> None:
    secret = "test-csrf-secret-at-least-32-characters-long"
    csrf = compute_csrf_token("sess-1", "user-1", secret)

    assert verify_csrf_token(
        provided_token=csrf,
        session_id="sess-1",
        user_id="user-1",
        secret=secret,
    )
    assert not verify_csrf_token(
        provided_token=csrf,
        session_id="sess-2",
        user_id="user-1",
        secret=secret,
    )
    assert not verify_csrf_token(
        provided_token=None,
        session_id="sess-1",
        user_id="user-1",
        secret=secret,
    )


def test_oauth_transaction_signing_rejects_tampering_and_expiry() -> None:
    secret = "test-oauth-tx-signing-secret-32-bytes-minimum"
    pkce = generate_pkce_pair()
    payload = OAuthTransactionPayload(
        state="state-123",
        nonce="nonce-456",
        code_verifier=pkce.code_verifier,
        next_path="/dashboard",
        issued_at=1_700_000_000,
    )
    signed = sign_oauth_transaction(payload, secret)

    verified = verify_oauth_transaction(
        signed,
        secret,
        max_age_seconds=600,
        now_epoch=1_700_000_100,
    )
    assert verified == payload

    tampered = "x" + signed[1:]
    assert (
        verify_oauth_transaction(tampered, secret, max_age_seconds=600, now_epoch=1_700_000_100)
        is None
    )

    assert (
        verify_oauth_transaction(signed, secret, max_age_seconds=600, now_epoch=1_700_000_700)
        is None
    )


def test_production_config_rejects_insecure_defaults() -> None:
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            database_url="postgresql+asyncpg://u:p@localhost:5433/PDF",
            session_hmac_secret=SecretStr("CHANGE_ME_GENERATE_32_BYTE_SECRET_SESSION"),
            csrf_hmac_secret=SecretStr("distinct-csrf-secret-at-least-32-characters"),
            oauth_tx_signing_secret=SecretStr("distinct-oauth-secret-at-least-32-chars"),
            password_pepper=SecretStr("distinct-pepper-secret-at-least-32-chars"),
            google_client_id="client-id",
            google_client_secret=SecretStr("client-secret"),
            google_redirect_uri=AnyHttpUrl("https://api.example.com/api/v1/auth/google/callback"),
            frontend_app_url=AnyHttpUrl("https://app.example.com"),
            allowed_origins=["https://app.example.com"],
            cookie_secure=True,
        )


def test_log_redaction_strips_secrets_and_dsn_passwords() -> None:
    sanitized = sanitize_log_value(
        "details",
        {
            "authorization": "Bearer super_secret_jwt",
            "session_token": "raw-token-value",
            "dsn": "postgresql+asyncpg://pdf_platform_app:secretpass123@localhost:5433/PDF",
        },
    )
    assert sanitized["authorization"] == "***REDACTED***"
    assert sanitized["session_token"] == "***REDACTED***"
    assert "secretpass123" not in sanitized["dsn"]

    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Callback query ?code=secret_auth_code&state=ok",
        args=(),
        exc_info=None,
    )
    SensitiveDataFilter().filter(record)
    assert "secret_auth_code" not in str(record.msg)


def test_validators_prevent_open_redirects_and_normalize_inputs() -> None:
    assert validate_safe_redirect_path("/documents/123") == "/documents/123"
    assert validate_safe_redirect_path("https://evil.example/steal") == "/dashboard"
    assert validate_safe_redirect_path("//evil.example/steal") == "/dashboard"
    assert validate_safe_redirect_path("/\\evil.example") == "/dashboard"

    assert normalize_email("  Alice.Founder@Example.COM ") == "alice.founder@example.com"
    slug = slugify_workspace_name("Praveen's Workspace!", suffix="ab12")
    assert slug == "praveen-s-workspace-ab12"
    assert time.time() > 0


def test_pbkdf2_sha256_password_hashing_uses_unique_salt_and_server_pepper() -> None:
    pepper_a = "test-server-pepper-at-least-32-bytes-alpha"
    pepper_b = "test-server-pepper-at-least-32-bytes-bravo"

    hash_1 = hash_password("StrongPass!2026", pepper=pepper_a, iterations=100_000)
    hash_2 = hash_password("StrongPass!2026", pepper=pepper_a, iterations=100_000)

    assert hash_1.startswith("pbkdf2_sha256$100000$")
    assert hash_1 != hash_2
    assert "StrongPass" not in hash_1
    assert verify_password("StrongPass!2026", hash_1, pepper=pepper_a) is True
    assert verify_password("WrongPass!2026", hash_1, pepper=pepper_a) is False
    assert verify_password("StrongPass!2026", hash_1, pepper=pepper_b) is False
    assert (
        verify_password("StrongPass!2026", "pbkdf2_sha256$100$salt$hash", pepper=pepper_a) is False
    )
