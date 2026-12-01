"""HTTP boundary hardening: security headers, body size limits, rate limiting.

Pure ASGI middleware, so it also sees WebSocket handshakes and streamed
bodies (a client can't bypass the size check by omitting Content-Length).

- Security headers on every HTTP response: no sniffing, no framing, no
  referrer, no caching of evidence or authentication responses, and a
  deny-all CSP for JSON (the interactive /docs pages keep their own).
- Request bodies over ``CHAINGUARD_MAX_BODY_BYTES`` (64 KiB) get 413 before
  the application parses them.
- A per-client token bucket on POST requests and WebSocket handshakes, the
  operations that run the pipeline, sign or touch the chain. Over the limit
  the client gets 429 with Retry-After. GET reads are not limited.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
    (b"cache-control", b"no-store"),
]
API_CSP = (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


def _env_number(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    return value if value > 0 and math.isfinite(value) else default


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        docs = scope.get("path", "").startswith(DOCS_PATHS)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                present = {name.lower() for name, _ in message.get("headers", [])}
                extra = [h for h in SECURITY_HEADERS if h[0] not in present]
                if not docs and API_CSP[0] not in present:
                    extra.append(API_CSP)
                message = {**message, "headers": list(message.get("headers", [])) + extra}
            await send(message)

        await self.app(scope, receive, send_with_headers)


async def _reject(send, status: int, code: str, headers=()):
    body = json.dumps({"detail": {"code": code}}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()), *headers]})
    await send({"type": "http.response.body", "body": body})


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    def __init__(self, app, max_bytes: int | None = None):
        self.app = app
        self.max_bytes = int(max_bytes or _env_number("CHAINGUARD_MAX_BODY_BYTES", 64 * 1024))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    return await _reject(send, 400, "INVALID_CONTENT_LENGTH")
                if declared > self.max_bytes:
                    return await _reject(send, 413, "REQUEST_TOO_LARGE")
        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not started:
                await _reject(send, 413, "REQUEST_TOO_LARGE")


class TokenBucketLimiter:
    """Thread-safe per-key token buckets; idle buckets are pruned."""

    def __init__(self, capacity: float, refill_per_second: float, *, clock=time.monotonic, max_keys: int = 10_000):
        self.capacity = capacity
        self.rate = refill_per_second
        self.clock = clock
        self.max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def take(self, key: str) -> float:
        """Consume one token. Returns 0 if allowed, else seconds until one is available."""
        with self._lock:
            now = self.clock()
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= 1:
                self._buckets[key] = (tokens - 1, now)
                if len(self._buckets) > self.max_keys:
                    self._prune(now)
                return 0.0
            self._buckets[key] = (tokens, now)
            return (1 - tokens) / self.rate

    def _prune(self, now: float) -> None:
        full_after = self.capacity / self.rate
        for key, (_, last) in list(self._buckets.items()):
            if now - last >= full_after:
                del self._buckets[key]
        while len(self._buckets) > self.max_keys:          # still too many: drop oldest
            del self._buckets[min(self._buckets, key=lambda k: self._buckets[k][1])]

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


# Shared by the app's middleware so operators and tests can inspect/reset it.
LIMITER = TokenBucketLimiter(
    _env_number("CHAINGUARD_RATE_LIMIT_BURST", 30),
    _env_number("CHAINGUARD_RATE_LIMIT_PER_SECOND", 5),
)


class RateLimitMiddleware:
    def __init__(self, app, limiter: TokenBucketLimiter | None = None):
        self.app = app
        self.limiter = limiter or LIMITER

    async def __call__(self, scope, receive, send):
        limited = scope["type"] == "websocket" or (scope["type"] == "http" and scope.get("method") == "POST")
        if limited:
            # The direct peer only: X-Forwarded-For is client-controlled
            # unless a trusted proxy strips it, and none is assumed here.
            client = (scope.get("client") or ("unknown", 0))[0]
            wait = self.limiter.take(f"{client}")
            if wait:
                retry = str(max(1, math.ceil(wait))).encode()
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008, "reason": "RATE_LIMITED"})
                    return
                return await _reject(send, 429, "RATE_LIMITED", [(b"retry-after", retry)])
        await self.app(scope, receive, send)
