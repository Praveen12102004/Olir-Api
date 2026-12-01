"""Typed environment-based application settings with startup security validation."""

import hashlib
import hmac
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import AnyHttpUrl, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app.core.constants import (
    DEFAULT_DOWNLOAD_TOKEN_TTL_SECONDS,
    DEFAULT_JOB_RETENTION_SECONDS,
    DEFAULT_MAX_MERGE_FILES,
    DEFAULT_MAX_PDF_PAGES,
    DEFAULT_MAX_UPLOAD_BYTES,
    DEFAULT_PROCESSING_TIMEOUT_SECONDS,
    MIN_SECRET_LENGTH,
)

EnvironmentType = Literal["development", "testing", "production"]


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: EnvironmentType = "development"
    app_name: str = "PDF OLIR API"
    app_version: str = "0.1.0"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_json: bool = True

    # Database
    database_url: str
    database_migration_url: str | None = None
    test_database_url: str | None = None
    test_database_migration_url: str | None = None
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_pool_timeout: int = Field(default=30, ge=1, le=120)

    # Cryptographic secrets (independent keys per security concern)
    session_hmac_secret: SecretStr
    csrf_hmac_secret: SecretStr
    oauth_tx_signing_secret: SecretStr
    password_pepper: SecretStr

    # Google OIDC
    google_client_id: str = Field(min_length=1)
    google_client_secret: SecretStr
    google_redirect_uri: AnyHttpUrl

    # Frontend & CORS
    frontend_app_url: AnyHttpUrl
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173"]
    )
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_domain: str | None = None

    # Abuse protection & scale concurrency
    rate_limit_auth_per_minute: int = Field(default=20, ge=1, le=600)
    rate_limit_api_per_minute: int = Field(default=180, ge=20, le=10000)
    rate_limit_max_buckets: int = Field(default=100_000, ge=500, le=2_000_000)
    trust_proxy_headers: bool = False
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "127.0.0.1/32",
            "::1/128",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]
    )
    public_read_cache_ttl_seconds: int = Field(default=10, ge=0, le=300)

    # Storage & Processing Limits (Milestone 1+)
    storage_backend: Literal["local", "azure_blob"] = "local"
    local_storage_root: str = Field(default="./storage", min_length=1)
    worker_mode: Literal["subprocess", "celery"] = "subprocess"
    redis_url: str = Field(default="redis://127.0.0.1:6379/0", min_length=1)
    max_concurrent_workers: int = Field(default=6, ge=1, le=64)
    worker_queue_timeout_seconds: float = Field(default=3.0, ge=0.2, le=30.0)
    azure_storage_account_url: str | None = None
    azure_storage_container: str = "pdfolir-private"
    download_signing_secret: SecretStr | None = None
    max_upload_bytes: int = Field(default=DEFAULT_MAX_UPLOAD_BYTES, ge=1024, le=512 * 1024 * 1024)
    max_pdf_pages: int = Field(default=DEFAULT_MAX_PDF_PAGES, ge=1, le=5000)
    max_merge_files: int = Field(default=DEFAULT_MAX_MERGE_FILES, ge=2, le=100)
    processing_timeout_seconds: int = Field(
        default=DEFAULT_PROCESSING_TIMEOUT_SECONDS, ge=5, le=600
    )
    download_token_ttl_seconds: int = Field(
        default=DEFAULT_DOWNLOAD_TOKEN_TTL_SECONDS, ge=60, le=3600
    )
    job_retention_seconds: int = Field(default=DEFAULT_JOB_RETENTION_SECONDS, ge=3600, le=2592000)

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        """Ensure asyncpg PostgreSQL driver is used for runtime DB connections."""
        if not value.startswith("postgresql+asyncpg://"):
            raise ValueError("database_url must use the 'postgresql+asyncpg://' scheme.")
        return value

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def parse_allowed_origins(cls, value: object) -> list[str]:
        """Accept either a JSON array string or comma-separated origin list."""
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                import json

                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("ALLOWED_ORIGINS JSON must be an array of origin strings.")
                return [str(item).strip().rstrip("/") for item in parsed if str(item).strip()]
            return [item.strip().rstrip("/") for item in stripped.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip().rstrip("/") for item in value if str(item).strip()]
        raise ValueError("allowed_origins must be a list or comma/JSON string.")

    @field_validator("cookie_domain", mode="before")
    @classmethod
    def normalize_cookie_domain(cls, value: object) -> str | None:
        """Normalize empty COOKIE_DOMAIN env vars to None."""
        if value is None:
            return None
        cleaned = str(value).strip()
        return cleaned or None

    @model_validator(mode="after")
    def validate_security_invariants(self) -> "Settings":
        """Enforce non-negotiable security settings across environments."""
        if "*" in self.allowed_origins:
            raise ValueError("Wildcard '*' is forbidden in allowed_origins.")
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ValueError("cookie_secure must be true when cookie_samesite is 'none'.")

        secrets_map = {
            "session_hmac_secret": self.session_hmac_secret.get_secret_value(),
            "csrf_hmac_secret": self.csrf_hmac_secret.get_secret_value(),
            "oauth_tx_signing_secret": self.oauth_tx_signing_secret.get_secret_value(),
            "password_pepper": self.password_pepper.get_secret_value(),
        }

        for name, secret_val in secrets_map.items():
            if len(secret_val) < MIN_SECRET_LENGTH:
                raise ValueError(f"{name} must be at least {MIN_SECRET_LENGTH} characters long.")
            if self.environment == "production" and secret_val.startswith("CHANGE_ME"):
                raise ValueError(f"{name} cannot use a placeholder value in production.")

        if self.environment == "production":
            if len(set(secrets_map.values())) != len(secrets_map):
                raise ValueError("HMAC and OAuth signing secrets must be distinct in production.")
            if self.download_signing_secret is not None:
                dl_secret = self.download_signing_secret.get_secret_value()
                if len(dl_secret) < MIN_SECRET_LENGTH or dl_secret.startswith("CHANGE_ME"):
                    raise ValueError("download_signing_secret must be a distinct strong secret.")
            if not self.cookie_secure:
                raise ValueError("cookie_secure must be true in production.")
            if not self.allowed_origins:
                raise ValueError("allowed_origins must be explicitly configured in production.")

        return self

    def get_download_signing_secret(self) -> str:
        """Return explicit download token signing secret or domain-derived fallback in dev/test."""
        if self.download_signing_secret is not None:
            return self.download_signing_secret.get_secret_value()
        return hmac.new(
            self.oauth_tx_signing_secret.get_secret_value().encode("utf-8"),
            b"pdfolir-download-token-v1",
            hashlib.sha256,
        ).hexdigest()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance validated from environment."""
    return Settings()
