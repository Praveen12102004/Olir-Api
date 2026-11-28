"""Cross-cutting immutable constants for the PDF Platform backend."""

from typing import Final

APP_SCHEMA: Final[str] = "app"
API_V1_PREFIX: Final[str] = "/api/v1"

# HTTP Headers
REQUEST_ID_HEADER: Final[str] = "X-Request-ID"
CSRF_HEADER_NAME: Final[str] = "X-CSRF-Token"

# Cookies
SESSION_COOKIE_NAME: Final[str] = "pdf_session"
CSRF_COOKIE_NAME: Final[str] = "pdf_csrf"
OAUTH_TX_COOKIE_NAME: Final[str] = "pdf_oauth_tx"

# Session & OAuth Lifetimes (seconds)
SESSION_IDLE_TTL_SECONDS: Final[int] = 7 * 24 * 60 * 60
SESSION_MAX_TTL_SECONDS: Final[int] = 30 * 24 * 60 * 60
SESSION_REFRESH_THRESHOLD_SECONDS: Final[int] = 15 * 60
OAUTH_TX_TTL_SECONDS: Final[int] = 10 * 60

# Security & Validation Bounds
MIN_SECRET_LENGTH: Final[int] = 32
MAX_USER_AGENT_LENGTH: Final[int] = 512
MAX_DISPLAY_NAME_LENGTH: Final[int] = 120
MAX_EMAIL_LENGTH: Final[int] = 320
MIN_USERNAME_LENGTH: Final[int] = 3
MAX_USERNAME_LENGTH: Final[int] = 64

# Password Hashing (OWASP PBKDF2-HMAC-SHA256) & Lockout Policy
PASSWORD_PBKDF2_ITERATIONS: Final[int] = 600_000
MAX_PASSWORD_FAILURES: Final[int] = 5
ACCOUNT_LOCKOUT_SECONDS: Final[int] = 15 * 60

# Defaults (India-first launch with global UTC timestamps)
DEFAULT_USER_LOCALE: Final[str] = "en-IN"
DEFAULT_USER_TIMEZONE: Final[str] = "UTC"

# Allowed OIDC Issuers for Google
GOOGLE_ALLOWED_ISSUERS: Final[frozenset[str]] = frozenset(
    {
        "https://accounts.google.com",
        "accounts.google.com",
    }
)
GOOGLE_OIDC_DISCOVERY_URL: Final[str] = (
    "https://accounts.google.com/.well-known/openid-configuration"
)

# PDF Storage, Upload & Processing Bounds
PDF_MAGIC_PREFIX: Final[bytes] = b"%PDF-"
PDF_MIME_TYPE: Final[str] = "application/pdf"
ZIP_MIME_TYPE: Final[str] = "application/zip"
PNG_MIME_TYPE: Final[str] = "image/png"
DEFAULT_MAX_UPLOAD_BYTES: Final[int] = 50 * 1024 * 1024
DEFAULT_MAX_PDF_PAGES: Final[int] = 500
DEFAULT_MAX_MERGE_FILES: Final[int] = 20
DEFAULT_PROCESSING_TIMEOUT_SECONDS: Final[int] = 60
DEFAULT_DOWNLOAD_TOKEN_TTL_SECONDS: Final[int] = 900
DEFAULT_JOB_RETENTION_SECONDS: Final[int] = 7 * 24 * 60 * 60

# Hybrid Processing Router Thresholds (Browser Safety Envelope)
BROWSER_MAX_BYTES: Final[int] = 25 * 1024 * 1024
BROWSER_MAX_PAGES: Final[int] = 60
BROWSER_MAX_MERGE_FILES: Final[int] = 5

# Rendering Bounds
MIN_THUMBNAIL_WIDTH: Final[int] = 80
MAX_THUMBNAIL_WIDTH: Final[int] = 480
DEFAULT_THUMBNAIL_WIDTH: Final[int] = 240
