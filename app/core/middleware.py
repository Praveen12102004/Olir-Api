"""HTTP middleware: request IDs, security headers, CORS, trusted IPs, and rate limits."""

from __future__ import annotations

import ipaddress
import logging
import re
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from threading import Lock
from typing import Any, Protocol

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
_PRIVATE_NO_STORE_PREFIXES = (
    f"{API_V1_PREFIX}/auth",
    f"{API_V1_PREFIX}/admin",
    f"{API_V1_PREFIX}/documents",
    f"{API_V1_PREFIX}/processing",
    f"{API_V1_PREFIX}/users",
    f"{API_V1_PREFIX}/organisations",
    f"{API_V1_PREFIX}/workflows",
    f"{API_V1_PREFIX}/scanner",
    f"{API_V1_PREFIX}/shares",
    f"{API_V1_PREFIX}/external",
)


class RateLimiter(Protocol):
    """Interface for technical abuse rate limiters (compatible with Redis multi-node pools)."""

    def check_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        """Return True if request is within quota, False when throttled."""
        ...


class InMemorySlidingWindowRateLimiter:
    """Thread-safe bounded LRU sliding-window rate limiter preventing OOM on huge IP bursts."""

    def __init__(self, *, max_buckets: int = 100_000) -> None:
        self._max_buckets = max(128, int(max_buckets))
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = Lock()

    def check_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        """Check and record an attempt inside the rolling time window with bounded memory."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                while len(self._buckets) >= self._max_buckets:
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


class RedisResilientRateLimiter:
    """Distributed fixed-window Redis rate limiter with automatic bounded LRU fallback."""

    def __init__(self, *, redis_url: str, fallback: RateLimiter) -> None:
        self._redis_url = redis_url
        self._fallback = fallback
        self._client: Any | None = None
        self._disabled_until = 0.0

    def _get_client(self) -> Any | None:
        if time.monotonic() < self._disabled_until:
            return None
        if self._client is not None:
            return self._client
        try:
            import redis

            self._client = redis.Redis.from_url(
                self._redis_url,
                socket_connect_timeout=0.35,
                socket_timeout=0.35,
                decode_responses=False,
            )
            return self._client
        except Exception as exc:
            logger.debug("Redis rate limiter fallback activated: %s", type(exc).__name__)
            self._disabled_until = time.monotonic() + 30.0
            return None

    def check_allowed(self, key: str, *, limit: int, window_seconds: int) -> bool:
        client = self._get_client()
        if client is None:
            return self._fallback.check_allowed(key, limit=limit, window_seconds=window_seconds)
        try:
            window_bucket = int(time.time() // max(1, window_seconds))
            redis_key = f"pdfolir:rl:{window_bucket}:{key}"
            pipe = client.pipeline(transaction=True)
            pipe.incr(redis_key, 1)
            pipe.expire(redis_key, window_seconds + 5)
            count, _ = pipe.execute()
            return int(count) <= limit
        except Exception as exc:
            logger.warning("Redis limiter error, falling back to LRU: %s", type(exc).__name__)
            self._disabled_until = time.monotonic() + 15.0
            return self._fallback.check_allowed(key, limit=limit, window_seconds=window_seconds)


def _ip_in_networks(
    ip_str: str, networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in networks)


def _extract_client_ip(request: Request, settings: Settings) -> str:
    """Resolve real client IP safely, validating trusted proxy CIDRs before reading headers."""
    peer_host = request.client.host if request.client and request.client.host else ""
    if not peer_host:
        return "unknown"

    if not settings.trust_proxy_headers:
        return peer_host

    trusted_nets = tuple(
        ipaddress.ip_network(cidr, strict=False)
        for cidr in settings.trusted_proxy_cidrs
        if cidr.strip()
    )
    if not _ip_in_networks(peer_host, trusted_nets):
        return peer_host

    xff = request.headers.get("x-forwarded-for", "")
    candidates = [part.strip() for part in xff.split(",") if part.strip()]
    for hop in reversed(candidates):
        try:
            parsed = str(ipaddress.ip_address(hop))
        except ValueError:
            continue
        if not _ip_in_networks(parsed, trusted_nets):
            return parsed
    return candidates[0] if candidates else peer_host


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
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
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
    if (
        response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
        and "Retry-After" not in response.headers
    ):
        response.headers["Retry-After"] = "5"
    if any(path.startswith(prefix) for prefix in _PRIVATE_NO_STORE_PREFIXES):
        response.headers["Cache-Control"] = "no-store, private"


def _select_rate_limit(
    *, method: str, req_path: str, settings: Settings
) -> tuple[str, int] | None:
    if req_path.startswith(f"{API_V1_PREFIX}/auth/google") or (
        req_path == f"{API_V1_PREFIX}/auth/login"
    ):
        return ("auth", settings.rate_limit_auth_per_minute)
    if method == "POST":
        if req_path == f"{API_V1_PREFIX}/reviews":
            return ("reviews", 10)
        if req_path == f"{API_V1_PREFIX}/leads":
            return ("leads", 15)
        if req_path == f"{API_V1_PREFIX}/ads/sponsor-requests":
            return ("sponsor_requests", 10)
        if req_path == f"{API_V1_PREFIX}/ads/impressions":
            return ("ads_impressions", 120)
        if req_path == f"{API_V1_PREFIX}/ads/clicks":
            return ("ads_clicks", 60)
        if req_path == f"{API_V1_PREFIX}/partner-keys/request":
            return ("partner_keys_req", 10)
        if req_path == f"{API_V1_PREFIX}/external/pdf/execute":
            return ("partner_api_ip", 120)
        if req_path == f"{API_V1_PREFIX}/pdf/public/execute":
            return ("public_pdf", 25)
        if req_path == f"{API_V1_PREFIX}/documents/upload":
            return ("docs_upload", 30)
        if req_path == f"{API_V1_PREFIX}/shares":
            return ("shares_create", 15)
        if req_path.startswith(f"{API_V1_PREFIX}/shares/"):
            return ("shares_consume", 40)
        if req_path == f"{API_V1_PREFIX}/scanner/rooms":
            return ("scanner_rooms", 20)
        if req_path.startswith(f"{API_V1_PREFIX}/scanner/rooms/") and req_path.endswith("/frames"):
            return ("scanner_frames", 45)
        if req_path.startswith(API_V1_PREFIX):
            return ("api_write", settings.rate_limit_api_per_minute)
    elif method in {"PUT", "PATCH", "DELETE"} and req_path.startswith(API_V1_PREFIX):
        return ("api_write", settings.rate_limit_api_per_minute)
    elif method == "GET" and req_path.startswith(API_V1_PREFIX):
        return ("api_read", max(600, settings.rate_limit_api_per_minute * 4))
    return None


class RequestContextAndSecurityMiddleware(BaseHTTPMiddleware):
    """Assigns X-Request-ID, attaches security headers, enforces bounded rate limits & logs."""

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
            limit_rule = _select_rate_limit(
                method=request.method,
                req_path=request.url.path,
                settings=self._settings,
            )

            if limit_rule is not None:
                bucket_prefix, per_min_limit = limit_rule
                client_ip = _extract_client_ip(request, self._settings)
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
                        headers={"Retry-After": "60", "X-RateLimit-Remaining": "0"},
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
    lru_limiter = InMemorySlidingWindowRateLimiter(max_buckets=settings.rate_limit_max_buckets)
    rate_limiter: RateLimiter = (
        RedisResilientRateLimiter(redis_url=settings.redis_url, fallback=lru_limiter)
        if settings.environment == "production"
        else lru_limiter
    )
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
            "Retry-After",
            "Content-Disposition",
            "X-PDFOLIR-Result",
            "X-Share-IV-B64",
            "X-Share-Mime-Type",
            "X-Share-Filename",
            "X-Share-Remaining-Downloads",
        ],
    )
