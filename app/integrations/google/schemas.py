"""Typed schemas for Google OpenID Connect verification."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class GoogleOIDCConfiguration:
    """Subset of Google OIDC discovery metadata used by the client."""

    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


@dataclass(frozen=True, slots=True)
class GoogleUserClaims:
    """Verified identity claims extracted from Google ID token."""

    sub: str
    email: str
    email_verified: bool
    name: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    picture: str | None = None
    locale: str | None = None
