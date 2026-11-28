"""Cryptographic token, HMAC, PKCE, and signed OAuth transaction primitives."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from app.core.constants import PASSWORD_PBKDF2_ITERATIONS

_PBKDF2_SCHEME = "pbkdf2_sha256"
_PBKDF2_SALT_BYTES = 16
_PBKDF2_DK_BYTES = 32
_MIN_PBKDF2_ITERATIONS = 100_000
DUMMY_PBKDF2_HASH = (
    "pbkdf2_sha256$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)


@dataclass(frozen=True, slots=True)
class PkcePair:
    """PKCE S256 verifier and challenge pair."""

    code_verifier: str
    code_challenge: str
    method: str = "S256"


@dataclass(frozen=True, slots=True)
class OAuthTransactionPayload:
    """Signed short-lived OAuth state/nonce/PKCE payload."""

    state: str
    nonce: str
    code_verifier: str
    next_path: str
    issued_at: int


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a URL-safe cryptographically random token (default 256 bits)."""
    return secrets.token_urlsafe(nbytes)


def hash_session_token(raw_token: str, secret: str) -> str:
    """Derive deterministic 64-char hex HMAC-SHA256 digest of a raw session token."""
    return hmac.new(
        secret.encode("utf-8"),
        raw_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def compute_csrf_token(session_id: str, user_id: str, secret: str) -> str:
    """Derive a cryptographic CSRF token bound to a server-side session."""
    message = f"{session_id}:{user_id}".encode()
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_csrf_token(
    *,
    provided_token: str | None,
    session_id: str,
    user_id: str,
    secret: str,
) -> bool:
    """Verify a client-supplied X-CSRF-Token in constant time."""
    if not provided_token:
        return False
    expected = compute_csrf_token(session_id, user_id, secret)
    return hmac.compare_digest(provided_token, expected)


def generate_pkce_pair() -> PkcePair:
    """Create a fresh RFC 7636 PKCE verifier and S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PkcePair(code_verifier=verifier, code_challenge=challenge)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def sign_oauth_transaction(
    payload: OAuthTransactionPayload,
    secret: str,
) -> str:
    """Serialize and HMAC-sign an ephemeral OAuth transaction payload."""
    body_dict = {
        "state": payload.state,
        "nonce": payload.nonce,
        "code_verifier": payload.code_verifier,
        "next_path": payload.next_path,
        "issued_at": payload.issued_at,
    }
    body_b64 = _b64url_encode(
        json.dumps(body_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signature = hmac.new(
        secret.encode("utf-8"),
        body_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{body_b64}.{signature}"


def verify_oauth_transaction(
    signed_value: str,
    secret: str,
    *,
    max_age_seconds: int,
    now_epoch: int | None = None,
) -> OAuthTransactionPayload | None:
    """Verify signature and TTL of an ephemeral OAuth transaction token."""
    if "." not in signed_value:
        return None
    body_b64, provided_sig = signed_value.split(".", 1)
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        body_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None

    try:
        raw_json = _b64url_decode(body_b64)
        data = json.loads(raw_json.decode("utf-8"))
        issued_at = int(data["issued_at"])
        current_time = int(time.time()) if now_epoch is None else now_epoch
        if current_time < issued_at - 30 or current_time - issued_at > max_age_seconds:
            return None
        return OAuthTransactionPayload(
            state=str(data["state"]),
            nonce=str(data["nonce"]),
            code_verifier=str(data["code_verifier"]),
            next_path=str(data["next_path"]),
            issued_at=issued_at,
        )
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def _derive_pbkdf2_digest(*, password: str, salt: bytes, pepper: str, iterations: int) -> bytes:
    """Apply server-side HMAC-SHA256 pepper then PBKDF2-HMAC-SHA256 key derivation."""
    peppered = hmac.new(
        pepper.encode("utf-8"),
        password.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return hashlib.pbkdf2_hmac(
        "sha256",
        peppered,
        salt,
        iterations,
        dklen=_PBKDF2_DK_BYTES,
    )


def hash_password(
    password: str,
    *,
    pepper: str,
    iterations: int = PASSWORD_PBKDF2_ITERATIONS,
) -> str:
    """Hash a plaintext password using per-user salt, server pepper, and PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt = secrets.token_bytes(_PBKDF2_SALT_BYTES)
    dk = _derive_pbkdf2_digest(
        password=password,
        salt=salt,
        pepper=pepper,
        iterations=iterations,
    )
    return f"{_PBKDF2_SCHEME}${iterations}${_b64url_encode(salt)}${_b64url_encode(dk)}"


def verify_password(
    password: str,
    stored_hash: str,
    *,
    pepper: str,
) -> bool:
    """Verify a password against a stored PBKDF2-HMAC-SHA256 hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != _PBKDF2_SCHEME:
        return False
    try:
        iterations = int(parts[1])
        if iterations < _MIN_PBKDF2_ITERATIONS:
            return False
        salt = _b64url_decode(parts[2])
        expected_dk = _b64url_decode(parts[3])
    except (ValueError, TypeError):
        return False

    if len(salt) < _PBKDF2_SALT_BYTES or len(expected_dk) != _PBKDF2_DK_BYTES:
        return False

    actual_dk = _derive_pbkdf2_digest(
        password=password,
        salt=salt,
        pepper=pepper,
        iterations=iterations,
    )
    return hmac.compare_digest(actual_dk, expected_dk)


@dataclass(frozen=True, slots=True)
class DownloadTokenPayload:
    """Short-lived HMAC-signed download authorization payload."""

    output_id: str
    organisation_id: str
    user_id: str
    issued_at: int
    expires_at: int


def sign_download_token(payload: DownloadTokenPayload, secret: str) -> str:
    """Sign download grant with HMAC-SHA256 for short-lived file downloads."""
    encoded_payload = _b64url_encode(
        json.dumps(
            {
                "oid": payload.output_id,
                "org": payload.organisation_id,
                "uid": payload.user_id,
                "iat": payload.issued_at,
                "exp": payload.expires_at,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signature = _b64url_encode(
        hmac.new(secret.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{encoded_payload}.{signature}"


def verify_download_token(
    token: str,
    secret: str,
    *,
    now_epoch: int | None = None,
) -> DownloadTokenPayload | None:
    """Verify HMAC signature and expiry of a short-lived download token."""
    try:
        encoded_payload, signature = token.split(".", 1)
    except ValueError:
        return None

    expected_sig = _b64url_encode(
        hmac.new(secret.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(signature, expected_sig):
        return None

    try:
        data = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
        now = int(time.time()) if now_epoch is None else now_epoch
        expires_at = int(data["exp"])
        issued_at = int(data["iat"])
        if now > expires_at or issued_at > now + 30:
            return None
        return DownloadTokenPayload(
            output_id=str(data["oid"]),
            organisation_id=str(data["org"]),
            user_id=str(data["uid"]),
            issued_at=issued_at,
            expires_at=expires_at,
        )
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None
