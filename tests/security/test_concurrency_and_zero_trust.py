"""Concurrency burst, bounded-memory rate limiter, proxy-spoof, and zero-trust tests."""

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from app.core.cache import TtlResponseCache
from app.core.config import Settings
from app.core.database import get_db_session
from app.core.exceptions import ServiceUnavailableError
from app.core.middleware import InMemorySlidingWindowRateLimiter, _extract_client_ip
from app.main import create_app
from app.modules.administration.service import AdministrationService
from app.modules.reviews.schemas import ReviewItemResponse
from app.modules.reviews.service import ReviewService
from app.workers.contracts import WorkerTaskRequest
from app.workers.dispatcher import SubprocessWorkerDispatcher
from fastapi import Request
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

pytestmark = pytest.mark.security


def _make_settings(**overrides: Any) -> Settings:
    base = {
        "environment": "testing",
        "database_url": "postgresql+asyncpg://u:p@localhost:5432/PDF_test",
        "session_hmac_secret": "s" * 48,
        "csrf_hmac_secret": "c" * 48,
        "oauth_tx_signing_secret": "o" * 48,
        "password_pepper": "p" * 48,
        "google_client_id": "test-client-id",
        "google_client_secret": "g" * 32,
        "google_redirect_uri": "http://localhost:8000/api/v1/auth/google/callback",
        "frontend_app_url": "http://localhost:5173",
        "allowed_origins": ["http://localhost:5173"],
    }
    base.update(overrides)
    return Settings(**base)


def _fake_request(*, peer_host: str, xff: str | None = None) -> Request:
    headers = []
    if xff is not None:
        headers.append((b"x-forwarded-for", xff.encode("latin-1")))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/platform/config",
        "headers": headers,
        "client": (peer_host, 12345),
        "scheme": "http",
        "server": ("localhost", 8000),
    }
    return Request(scope)


def test_rate_limiter_bounds_memory_under_million_ip_simulation() -> None:
    limiter = InMemorySlidingWindowRateLimiter(max_buckets=400)
    for idx in range(1500):
        assert limiter.check_allowed(
            f"pub:10.0.{idx // 255}.{idx % 255}", limit=5, window_seconds=60
        )
    assert len(limiter._buckets) <= 400

    victim = "pub:198.51.100.99"
    for _ in range(5):
        assert limiter.check_allowed(victim, limit=5, window_seconds=60) is True
    assert limiter.check_allowed(victim, limit=5, window_seconds=60) is False


def test_trusted_proxy_ip_extraction_blocks_header_spoofing() -> None:
    strict_settings = _make_settings(trust_proxy_headers=False)
    spoof_req = _fake_request(peer_host="203.0.113.50", xff="198.51.100.1")
    assert _extract_client_ip(spoof_req, strict_settings) == "203.0.113.50"

    proxy_settings = _make_settings(
        trust_proxy_headers=True,
        trusted_proxy_cidrs=["10.0.0.0/8", "127.0.0.1/32"],
    )
    untrusted_peer_req = _fake_request(peer_host="203.0.113.77", xff="1.2.3.4")
    assert _extract_client_ip(untrusted_peer_req, proxy_settings) == "203.0.113.77"

    trusted_proxy_req = _fake_request(peer_host="10.1.2.3", xff="198.51.100.44, 10.9.8.7")
    assert _extract_client_ip(trusted_proxy_req, proxy_settings) == "198.51.100.44"


def test_ttl_cache_deduplicates_reads_and_invalidates_by_prefix() -> None:
    cache = TtlResponseCache(max_entries=100)
    cache.set("ads:starting:/", {"ok": 1}, ttl_seconds=30)
    cache.set("platform:config", {"v": 2}, ttl_seconds=30)
    assert cache.get("ads:starting:/") == {"ok": 1}
    assert cache.invalidate_prefix("ads:") == 1
    assert cache.get("ads:starting:/") is None
    assert cache.get("platform:config") == {"v": 2}


async def test_worker_semaphore_limits_concurrent_processes_and_sheds_overflow() -> None:
    dispatcher = SubprocessWorkerDispatcher(max_concurrent_workers=2, queue_timeout_seconds=0.25)
    active = 0
    max_observed = 0

    async def fake_exec(_req: WorkerTaskRequest) -> Any:
        nonlocal active, max_observed
        active += 1
        max_observed = max(max_observed, active)
        await asyncio.sleep(0.45)
        active -= 1
        return SimpleNamespace(status="ok", duration_ms=45, inspection={}, artifacts=[])

    dispatcher._execute_subprocess = fake_exec  # type: ignore[method-assign]
    req = WorkerTaskRequest(operation="inspect_pdf", input_blobs=[b"%PDF-1.4\n"])
    results = await asyncio.gather(
        *(dispatcher.run_task(req) for _ in range(6)),
        return_exceptions=True,
    )
    assert max_observed <= 2
    busy_errors = [
        r
        for r in results
        if isinstance(r, ServiceUnavailableError) and r.error_code == "PROCESSING_CAPACITY_BUSY"
    ]
    assert len(busy_errors) >= 2


async def test_zero_trust_unauthorized_access_origin_headers_and_flood_protection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _make_settings()
    app = create_app(settings)
    app.state.settings = settings
    app.state.db_manager = SimpleNamespace(session_factory=lambda: None)
    app.state.storage_provider = SimpleNamespace()
    app.state.worker_dispatcher = SubprocessWorkerDispatcher()

    async def _fake_db_session() -> AsyncIterator[Any]:
        yield SimpleNamespace()

    app.dependency_overrides[get_db_session] = _fake_db_session

    async def _always_enabled(*_args: Any, **_kwargs: Any) -> bool:
        return True

    async def _fake_submit_review(*_args: Any, payload: Any, **_kwargs: Any) -> ReviewItemResponse:
        return ReviewItemResponse(
            id=uuid.uuid4(),
            author_name=payload.author_name,
            rating=payload.rating,
            tool_used=payload.tool_used,
            comment=payload.comment,
            moderation_status="published",
            created_at=datetime.now(UTC),
        )

    monkeypatch.setattr(AdministrationService, "is_control_enabled", staticmethod(_always_enabled))
    monkeypatch.setattr(ReviewService, "submit_review", _fake_submit_review)

    # Reject cross-origin WebSocket hijacking attempts strictly with policy violation (1008)
    sync_client = TestClient(app)
    with pytest.raises(WebSocketDisconnect) as ws_exc, sync_client.websocket_connect(
        f"/api/v1/scanner/ws/{uuid.uuid4()}?token=0123456789abcdef",
        headers={"Origin": "https://attacker.invalid"},
    ):
        pass
    assert ws_exc.value.code == 1008

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://localhost:8000",
    ) as client:
        private_gets = [
            "/api/v1/users/me",
            "/api/v1/organisations",
            "/api/v1/documents",
            "/api/v1/processing/jobs",
            "/api/v1/workflows",
            "/api/v1/admin/overview",
            "/api/v1/admin/controls/settings",
            "/api/v1/admin/ads/overview",
            "/api/v1/admin/partner-keys",
            "/api/v1/admin/leads",
            "/api/v1/admin/revenue",
        ]
        for path in private_gets:
            resp = await client.get(path)
            assert resp.status_code == 401, f"{path} unexpectedly allowed {resp.status_code}"
            assert resp.headers.get("X-Frame-Options") == "DENY"
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
            assert "no-store" in (resp.headers.get("Cache-Control") or "")

        # Cross-origin malicious site blocked on public tool execution & sponsor submission
        evil_origin = await client.post(
            "/api/v1/pdf/public/execute",
            headers={"Origin": "https://attacker.invalid"},
            data={"operation": "inspect_pdf", "params_json": "{}"},
        )
        assert evil_origin.status_code == 403

        # Missing external API key rejected strictly with 401
        ext_unauth = await client.post(
            "/api/v1/external/pdf/execute",
            data={"operation": "inspect_pdf", "params_json": "{}"},
        )
        assert ext_unauth.status_code == 401

        # Forged random X-Request-ID sanitized instead of echoing injection payloads
        injected = await client.get(
            "/health/live",
            headers={"X-Request-ID": "bad\r\nid<script>"},
        )
        assert injected.status_code == 200
        returned_rid = injected.headers.get("X-Request-ID") or ""
        assert "\r" not in returned_rid and "<script>" not in returned_rid
        uuid.UUID(returned_rid)

        # Rapid burst against public POST /reviews rate limit -> enforces HTTP 429 + Retry-After
        responses = []
        started = time.perf_counter()
        for idx in range(14):
            r = await client.post(
                "/api/v1/reviews",
                headers={"Origin": "http://localhost:5173"},
                json={
                    "author_name": f"User {idx}",
                    "rating": 5,
                    "tool_used": "Merge PDF",
                    "comment": "Fast reliable tool test comment.",
                },
            )
            responses.append(r)
        assert (time.perf_counter() - started) < 10.0
        throttled = [r for r in responses if r.status_code == 429]
        assert throttled, "Expected HTTP 429 on review burst"
        assert throttled[0].headers.get("Retry-After") == "60"
