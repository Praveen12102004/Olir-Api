"""HTTP middleware: request correlation, security headers, CORS, and rate limiting."""

import logging
import re
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from threading import Lock
from typing import Protocol

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from app.core.config import Settings
from app.core.constants import API_V1_PREFIX, REQUEST_ID_HEADER
from app.core.logging import request_id_ctx

logger = logging.getLogger(__name__)

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class RateLimiter(Protocol):
    """Interface for technical abuse rate limiters (compatible with future Redis backend)."""

    def check_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        """Return True if request is within quota, False when throttled."""
        ...


class InMemorySlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter for single-instance deployment."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        """Check and record an attempt inside the rolling time window."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


def _extract_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _apply_security_headers(
    response: Response,
    *,
    request_id: str,
    path: str,
    environment: str,
) -> None:
    response.headers[REQUEST_ID_HEADER] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "worker-src 'self' blob:; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob: https:; "
        "connect-src 'self' https://accounts.google.com ws: wss:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    if environment == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if path.startswith(f"{API_V1_PREFIX}/auth"):
        response.headers["Cache-Control"] = "no-store"


class RequestContextAndSecurityMiddleware(BaseHTTPMiddleware):
    """Assigns X-Request-ID, attaches security headers, and records safe access logs."""

    def __init__(self, app: ASGIApp, settings: Settings, rate_limiter: RateLimiter) -> None:
        super().__init__(app)
        self._settings = settings
        self._rate_limiter = rate_limiter

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        raw_req_id = request.headers.get(REQUEST_ID_HEADER, "").strip()
        request_id = raw_req_id if _SAFE_REQUEST_ID_RE.match(raw_req_id) else str(uuid.uuid4())
        token = request_id_ctx.set(request_id)
        started = time.perf_counter()

        try:
            limit_rule: tuple[str, int] | None = None
            req_path = request.url.path
            if req_path.startswith(f"{API_V1_PREFIX}/auth/google") or (
                req_path == f"{API_V1_PREFIX}/auth/login"
            ):
                limit_rule = ("auth", self._settings.rate_limit_auth_per_minute)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/reviews":
                limit_rule = ("reviews", 10)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/leads":
                limit_rule = ("leads", 15)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/ads/sponsor-requests":
                limit_rule = ("sponsor_requests", 10)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/ads/impressions":
                limit_rule = ("ads_impressions", 120)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/ads/clicks":
                limit_rule = ("ads_clicks", 60)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/partner-keys/request":
                limit_rule = ("partner_keys_req", 10)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/pdf/public/execute":
                limit_rule = ("public_pdf", 25)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/shares":
                limit_rule = ("shares_create", 15)
            elif request.method == "POST" and req_path.startswith(f"{API_V1_PREFIX}/shares/"):
                limit_rule = ("shares_consume", 40)
            elif request.method == "POST" and req_path == f"{API_V1_PREFIX}/scanner/rooms":
                limit_rule = ("scanner_rooms", 20)

            if limit_rule is not None:
                bucket_prefix, per_min_limit = limit_rule
                client_ip = _extract_client_ip(request)
                allowed = self._rate_limiter.check_allowed(
                    f"{bucket_prefix}:{client_ip}",
                    limit=per_min_limit,
                    window_seconds=60,
                )
                if not allowed:
                    throttled = JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={
                            "error": {
                                "code": "RATE_LIMIT_EXCEEDED",
                                "message": "Too many requests. Please try again later.",
                                "request_id": request_id,
                            }
                        },
                    )
                    _apply_security_headers(
                        throttled,
                        request_id=request_id,
                        path=request.url.path,
                        environment=self._settings.environment,
                    )
                    return throttled

            response = await call_next(request)
            duration_ms = round((time.perf_counter() - started) * 1000, 2)

            _apply_security_headers(
                response,
                request_id=request_id,
                path=request.url.path,
                environment=self._settings.environment,
            )

            logger.info(
                "HTTP request completed",
                extra={
                    "operation": "http_access",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                },
            )
            return response
        finally:
            request_id_ctx.reset(token)


def configure_middleware(app: FastAPI, settings: Settings) -> None:
    """Register CORS and security/logging middleware in correct order."""
    rate_limiter: RateLimiter = InMemorySlidingWindowRateLimiter()
    app.state.rate_limiter = rate_limiter

    app.add_middleware(
        RequestContextAndSecurityMiddleware,
        settings=settings,
        rate_limiter=rate_limiter,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "X-API-Key", REQUEST_ID_HEADER],
        expose_headers=[
            REQUEST_ID_HEADER,
            "X-CSRF-Token",
            "Content-Disposition",
            "X-PDFOLIR-Result",
            "X-Share-IV-B64",
            "X-Share-Mime-Type",
            "X-Share-Filename",
            "X-Share-Remaining-Downloads",
        ],
    )
