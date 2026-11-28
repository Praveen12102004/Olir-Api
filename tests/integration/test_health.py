"""Integration tests for health probes, error envelopes, and middleware headers."""

import httpx
import pytest
from app.core.database import DatabaseManager
from fastapi import FastAPI

pytestmark = pytest.mark.integration


async def test_health_live_returns_ok_and_security_headers(
    async_client: httpx.AsyncClient,
) -> None:
    response = await async_client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert "x-request-id" in response.headers
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"


async def test_unknown_route_returns_standard_error_envelope(
    async_client: httpx.AsyncClient,
) -> None:
    response = await async_client.get("/api/v1/does-not-exist")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "NOT_FOUND"
    assert body["error"]["request_id"] == response.headers["x-request-id"]


async def test_health_ready_returns_503_when_database_unreachable(
    app: FastAPI,
    async_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _unreachable(_self: DatabaseManager) -> bool:
        return False

    monkeypatch.setattr(DatabaseManager, "check_readiness", _unreachable)
    assert app.state.db_manager is not None
    response = await async_client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "checks": {"database": "unavailable"},
    }
