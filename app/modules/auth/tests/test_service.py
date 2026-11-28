"""Unit tests for GoogleOIDCClient cryptographic RS256 JWKS verification and PKCE."""

import json
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.core.exceptions import UnauthorizedError
from app.integrations.google.client import GoogleOIDCClient


def _generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "test-kid-1"
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, public_jwk


def _make_signed_id_token(
    private_key: rsa.RSAPrivateKey,
    *,
    kid: str = "test-kid-1",
    iss: str = "https://accounts.google.com",
    aud: str = "test-client-id",
    sub: str = "google-sub-001",
    email: str = "founder@pdfolir.in",
    email_verified: bool = True,
    nonce: str = "expected-nonce",
    exp_offset_seconds: int = 600,
) -> str:
    now = int(time.time())
    payload = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "email": email,
        "email_verified": email_verified,
        "nonce": nonce,
        "name": "Aarav Mehta",
        "given_name": "Aarav",
        "family_name": "Mehta",
        "iat": now,
        "exp": now + exp_offset_seconds,
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


async def test_google_oidc_client_builds_pkce_url_exchanges_code_and_verifies_jwt() -> None:
    private_key, public_jwk = _generate_rsa_keypair()
    valid_jwt = _make_signed_id_token(private_key)
    captured_token_form: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://accounts.google.com/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token_endpoint": "https://oauth2.googleapis.com/token",
                    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                },
            )
        if str(request.url) == "https://www.googleapis.com/oauth2/v3/certs":
            return httpx.Response(200, json={"keys": [public_jwk]})
        if str(request.url) == "https://oauth2.googleapis.com/token":
            from urllib.parse import parse_qs

            parsed = parse_qs(request.content.decode("utf-8"))
            for k, v in parsed.items():
                captured_token_form[k] = v[0]
            return httpx.Response(200, json={"id_token": valid_jwt, "token_type": "Bearer"})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GoogleOIDCClient(
            client_id="test-client-id",
            client_secret="test-client-secret",
            redirect_uri="http://localhost:8000/api/v1/auth/google/callback",
            http_client=http_client,
        )
        auth_url = await client.build_authorization_url(
            state="state-xyz",
            nonce="expected-nonce",
            code_challenge="challenge-abc",
        )
        assert "code_challenge=challenge-abc" in auth_url
        assert "code_challenge_method=S256" in auth_url
        assert "nonce=expected-nonce" in auth_url

        id_token = await client.exchange_code_for_id_token(
            code="auth-code-1",
            code_verifier="verifier-secret-1",
        )
        assert captured_token_form["code_verifier"] == "verifier-secret-1"
        assert captured_token_form["code"] == "auth-code-1"

        claims = await client.verify_id_token(id_token=id_token, expected_nonce="expected-nonce")
        assert claims.sub == "google-sub-001"
        assert claims.email == "founder@pdfolir.in"
        assert claims.email_verified is True


async def test_google_oidc_client_rejects_bad_nonce_issuer_audience_expiry_and_unverified() -> None:
    private_key, public_jwk = _generate_rsa_keypair()

    def handler(request: httpx.Request) -> httpx.Response:
        if "openid-configuration" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token_endpoint": "https://oauth2.googleapis.com/token",
                    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                },
            )
        if "certs" in str(request.url):
            return httpx.Response(200, json={"keys": [public_jwk]})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GoogleOIDCClient(
            client_id="test-client-id",
            client_secret="test-client-secret",
            redirect_uri="http://localhost:8000/api/v1/auth/google/callback",
            http_client=http_client,
        )

        # Wrong nonce
        bad_nonce_tok = _make_signed_id_token(private_key, nonce="wrong-nonce")
        with pytest.raises(UnauthorizedError, match="nonce"):
            await client.verify_id_token(id_token=bad_nonce_tok, expected_nonce="expected-nonce")

        # Wrong issuer
        bad_iss_tok = _make_signed_id_token(private_key, iss="https://evil.example")
        with pytest.raises(UnauthorizedError):
            await client.verify_id_token(id_token=bad_iss_tok, expected_nonce="expected-nonce")

        # Wrong audience
        bad_aud_tok = _make_signed_id_token(private_key, aud="other-client-id")
        with pytest.raises(UnauthorizedError):
            await client.verify_id_token(id_token=bad_aud_tok, expected_nonce="expected-nonce")

        # Expired token
        expired_tok = _make_signed_id_token(private_key, exp_offset_seconds=-120)
        with pytest.raises(UnauthorizedError):
            await client.verify_id_token(id_token=expired_tok, expected_nonce="expected-nonce")

        # Unverified email
        unverified_tok = _make_signed_id_token(private_key, email_verified=False)
        with pytest.raises(UnauthorizedError, match="verified"):
            await client.verify_id_token(id_token=unverified_tok, expected_nonce="expected-nonce")
