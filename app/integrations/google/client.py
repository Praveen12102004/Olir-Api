"""Async Google OpenID Connect client with PKCE, JWKS caching, and ID token validation."""

import asyncio
import hmac
import logging
import time
from typing import Any, Protocol
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWK

from app.core.constants import GOOGLE_ALLOWED_ISSUERS, GOOGLE_OIDC_DISCOVERY_URL
from app.core.exceptions import ExternalServiceError, UnauthorizedError
from app.integrations.google.schemas import GoogleOIDCConfiguration, GoogleUserClaims

logger = logging.getLogger(__name__)

_DEFAULT_DISCOVERY_TTL_SECONDS = 3600
_DEFAULT_JWKS_TTL_SECONDS = 300
_HTTP_TIMEOUT_SECONDS = 10.0


class GoogleOIDCProvider(Protocol):
    """Protocol for Google OIDC operations (allows deterministic fakes in tests)."""

    async def build_authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_challenge: str,
    ) -> str:
        """Build Google OAuth 2.0 authorization URL with PKCE S256."""
        ...

    async def exchange_code_for_id_token(
        self,
        *,
        code: str,
        code_verifier: str,
    ) -> str:
        """Exchange authorization code + PKCE verifier for Google ID token."""
        ...

    async def verify_id_token(
        self,
        *,
        id_token: str,
        expected_nonce: str,
    ) -> GoogleUserClaims:
        """Verify Google ID token signature, claims, nonce, and email verification."""
        ...


class GoogleOIDCClient:
    """Production async client for Google OpenID Connect Authorization Code + PKCE."""

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        discovery_url: str = GOOGLE_OIDC_DISCOVERY_URL,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._redirect_uri = redirect_uri
        self._discovery_url = discovery_url
        self._http_client = http_client

        self._discovery_lock = asyncio.Lock()
        self._jwks_lock = asyncio.Lock()
        self._discovery_cache: tuple[GoogleOIDCConfiguration, float] | None = None
        self._jwks_cache: tuple[dict[str, PyJWK], float] | None = None

    async def _get_http_client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._http_client is not None:
            return self._http_client, False
        return httpx.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS), True

    async def _get_discovery(self) -> GoogleOIDCConfiguration:
        now = time.monotonic()
        if self._discovery_cache is not None:
            config, expires_at = self._discovery_cache
            if now < expires_at:
                return config

        async with self._discovery_lock:
            now = time.monotonic()
            if self._discovery_cache is not None and now < self._discovery_cache[1]:
                return self._discovery_cache[0]

            client, owns_client = await self._get_http_client()
            try:
                response = await client.get(self._discovery_url)
                response.raise_for_status()
                data = response.json()
                config = GoogleOIDCConfiguration(
                    authorization_endpoint=str(data["authorization_endpoint"]),
                    token_endpoint=str(data["token_endpoint"]),
                    jwks_uri=str(data["jwks_uri"]),
                )
            except (httpx.HTTPError, KeyError, ValueError, TypeError) as exc:
                logger.warning(
                    "Failed to fetch Google OIDC discovery metadata",
                    extra={"operation": "google_oidc_discovery", "error_category": "OIDC_CONFIG"},
                )
                raise ExternalServiceError(
                    "Unable to reach Google authentication configuration.",
                    code="AUTH_OIDC_DISCOVERY_FAILED",
                ) from exc
            finally:
                if owns_client:
                    await client.aclose()

            self._discovery_cache = (config, now + _DEFAULT_DISCOVERY_TTL_SECONDS)
            return config

    async def _get_signing_key(self, kid: str) -> PyJWK | None:
        now = time.monotonic()
        if self._jwks_cache is not None:
            keys_map, expires_at = self._jwks_cache
            if now < expires_at and kid in keys_map:
                return keys_map[kid]

        discovery = await self._get_discovery()
        async with self._jwks_lock:
            now = time.monotonic()
            if self._jwks_cache is not None:
                keys_map, expires_at = self._jwks_cache
                if now < expires_at and kid in keys_map:
                    return keys_map[kid]

            client, owns_client = await self._get_http_client()
            try:
                response = await client.get(discovery.jwks_uri)
                response.raise_for_status()
                payload = response.json()
                raw_keys = payload.get("keys", [])
                parsed_keys: dict[str, PyJWK] = {}
                for raw_key in raw_keys:
                    if isinstance(raw_key, dict) and isinstance(raw_key.get("kid"), str):
                        parsed_keys[raw_key["kid"]] = PyJWK.from_dict(raw_key)
            except (httpx.HTTPError, ValueError, TypeError, jwt.PyJWTError) as exc:
                logger.warning(
                    "Failed to fetch Google JWKS",
                    extra={"operation": "google_jwks", "error_category": "JWKS_FETCH"},
                )
                raise ExternalServiceError(
                    "Unable to verify Google signing keys.",
                    code="AUTH_JWKS_FETCH_FAILED",
                ) from exc
            finally:
                if owns_client:
                    await client.aclose()

            self._jwks_cache = (parsed_keys, now + _DEFAULT_JWKS_TTL_SECONDS)
            return parsed_keys.get(kid)

    async def build_authorization_url(
        self,
        *,
        state: str,
        nonce: str,
        code_challenge: str,
    ) -> str:
        """Construct Google OIDC authorization URL with PKCE, state, and nonce."""
        discovery = await self._get_discovery()
        params = urlencode(
            {
                "client_id": self._client_id,
                "redirect_uri": self._redirect_uri,
                "response_type": "code",
                "scope": "openid email profile",
                "state": state,
                "nonce": nonce,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "prompt": "select_account",
            }
        )
        return f"{discovery.authorization_endpoint}?{params}"

    async def exchange_code_for_id_token(
        self,
        *,
        code: str,
        code_verifier: str,
    ) -> str:
        """Exchange authorization code with Google token endpoint and return ID token only."""
        discovery = await self._get_discovery()
        client, owns_client = await self._get_http_client()
        try:
            response = await client.post(
                discovery.token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "redirect_uri": self._redirect_uri,
                    "code_verifier": code_verifier,
                },
                headers={"Accept": "application/json"},
            )
            if response.status_code >= 400:
                raise UnauthorizedError(
                    "Google authorization code exchange failed.",
                    code="AUTH_GOOGLE_CODE_EXCHANGE_FAILED",
                )
            data: dict[str, Any] = response.json()
        except UnauthorizedError:
            raise
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            logger.warning(
                "Google token endpoint call failed",
                extra={"operation": "google_token_exchange", "error_category": "OIDC_HTTP"},
            )
            raise ExternalServiceError(
                "Unable to complete authentication with Google.",
                code="AUTH_GOOGLE_UNAVAILABLE",
            ) from exc
        finally:
            if owns_client:
                await client.aclose()

        id_token = data.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise UnauthorizedError(
                "Google authentication response did not include a valid ID token.",
                code="AUTH_MISSING_ID_TOKEN",
            )
        return id_token

    async def verify_id_token(
        self,
        *,
        id_token: str,
        expected_nonce: str,
    ) -> GoogleUserClaims:
        """Validate Google ID token signature, issuer, audience, expiry, nonce, and claims."""
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise UnauthorizedError(
                "Invalid Google identity token.",
                code="AUTH_INVALID_ID_TOKEN",
            ) from exc

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise UnauthorizedError(
                "Google identity token missing key identifier.",
                code="AUTH_INVALID_ID_TOKEN",
            )

        jwk = await self._get_signing_key(kid)
        if jwk is None:
            raise UnauthorizedError(
                "Google identity token signed by unknown key.",
                code="AUTH_INVALID_ID_TOKEN",
            )

        try:
            claims = jwt.decode(
                id_token,
                key=jwk.key,
                algorithms=["RS256", "ES256"],
                audience=self._client_id,
                issuer=list(GOOGLE_ALLOWED_ISSUERS),
                leeway=30,
                options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise UnauthorizedError(
                "Google identity token validation failed.",
                code="AUTH_INVALID_ID_TOKEN",
            ) from exc

        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, expected_nonce):
            raise UnauthorizedError(
                "Invalid authentication nonce.",
                code="AUTH_INVALID_NONCE",
            )

        subject = claims.get("sub")
        email = claims.get("email")
        email_verified = claims.get("email_verified")

        if not isinstance(subject, str) or not subject.strip():
            raise UnauthorizedError(
                "Google identity token missing subject claim.",
                code="AUTH_INVALID_ID_TOKEN",
            )
        if not isinstance(email, str) or "@" not in email:
            raise UnauthorizedError(
                "Google identity token missing valid email claim.",
                code="AUTH_INVALID_ID_TOKEN",
            )
        if email_verified is not True:
            raise UnauthorizedError(
                "Your Google email address must be verified before signing in.",
                code="AUTH_EMAIL_NOT_VERIFIED",
            )

        return GoogleUserClaims(
            sub=subject.strip(),
            email=email.strip(),
            email_verified=True,
            name=_optional_str(claims.get("name")),
            given_name=_optional_str(claims.get("given_name")),
            family_name=_optional_str(claims.get("family_name")),
            picture=_optional_str(claims.get("picture")),
            locale=_optional_str(claims.get("locale")),
        )


def _optional_str(value: object) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned or None
    return None
