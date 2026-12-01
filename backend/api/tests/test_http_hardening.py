"""HTTP boundary hardening: headers, body limits, rate limits, narrowed CORS."""

import unittest

from fastapi import FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.api.security import (
    BodySizeLimitMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware, TokenBucketLimiter,
)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def build_app(limiter, max_bytes=1024):
    app = FastAPI()

    @app.get("/api/thing")
    def thing():
        return {"ok": True}

    @app.post("/api/echo")
    async def echo(request: Request):
        return {"bytes": len(await request.body())}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        await websocket.accept()
        await websocket.send_json({"hello": True})
        await websocket.close()

    app.add_middleware(BodySizeLimitMiddleware, max_bytes=max_bytes)
    app.add_middleware(RateLimitMiddleware, limiter=limiter)
    app.add_middleware(SecurityHeadersMiddleware)
    return app


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.limiter = TokenBucketLimiter(3, 1, clock=self.clock)
        self.client = TestClient(build_app(self.limiter))

    def test_security_headers_on_every_response(self):
        for response in (self.client.get("/api/thing"), self.client.get("/missing"),
                         self.client.post("/api/echo", content=b"x" * 2048)):
            self.assertEqual(response.headers["x-content-type-options"], "nosniff")
            self.assertEqual(response.headers["x-frame-options"], "DENY")
            self.assertEqual(response.headers["referrer-policy"], "no-referrer")
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertIn("default-src 'none'", response.headers["content-security-policy"])

    def test_docs_keep_their_own_csp(self):
        response = self.client.get("/docs")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("content-security-policy", response.headers)
        self.assertEqual(response.headers["x-frame-options"], "DENY")

    def test_declared_oversized_body_is_rejected_before_parsing(self):
        self.assertEqual(self.client.post("/api/echo", content=b"x" * 1024).json(), {"bytes": 1024})
        response = self.client.post("/api/echo", content=b"x" * 1025)
        self.assertEqual((response.status_code, response.json()), (413, {"detail": {"code": "REQUEST_TOO_LARGE"}}))

    def test_streamed_body_without_length_is_still_limited(self):
        def chunks():
            for _ in range(5):
                yield b"y" * 400
        response = self.client.post("/api/echo", content=chunks())
        self.assertEqual(response.status_code, 413)

    def test_invalid_content_length(self):
        response = self.client.post("/api/echo", content=b"{}", headers={"content-length": "abc"})
        self.assertIn(response.status_code, (400, 413))

    def test_post_burst_is_rate_limited_and_refills(self):
        for _ in range(3):
            self.assertEqual(self.client.post("/api/echo", content=b"{}").status_code, 200)
        limited = self.client.post("/api/echo", content=b"{}")
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.json(), {"detail": {"code": "RATE_LIMITED"}})
        self.assertEqual(limited.headers["retry-after"], "1")
        self.assertEqual(limited.headers["x-content-type-options"], "nosniff")
        for _ in range(10):                                     # reads stay available
            self.assertEqual(self.client.get("/api/thing").status_code, 200)
        self.clock.now += 1.0
        self.assertEqual(self.client.post("/api/echo", content=b"{}").status_code, 200)
        self.assertEqual(self.client.post("/api/echo", content=b"{}").status_code, 429)

    def test_websocket_handshakes_count_against_the_limit(self):
        for _ in range(3):
            with self.client.websocket_connect("/ws") as ws:
                self.assertEqual(ws.receive_json(), {"hello": True})
        with self.assertRaises(WebSocketDisconnect) as closed:
            with self.client.websocket_connect("/ws") as ws:
                ws.receive_json()
        self.assertEqual(closed.exception.code, 1008)

    def test_buckets_are_per_client_and_pruned(self):
        limiter = TokenBucketLimiter(1, 1, clock=self.clock, max_keys=3)
        self.assertEqual(limiter.take("a"), 0)
        self.assertGreater(limiter.take("a"), 0)
        self.assertEqual(limiter.take("b"), 0)                   # independent client
        for key in ("c", "d", "e"):
            self.clock.now += 0.1
            limiter.take(key)
        self.assertLessEqual(len(limiter._buckets), 3)


class RealAppCorsTests(unittest.TestCase):
    def setUp(self):
        from backend.api.main import app
        self.client = TestClient(app)

    def preflight(self, header):
        return self.client.options("/api/governance/evaluate", headers={
            "Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": header})

    def test_signed_header_is_allowed_arbitrary_headers_are_not(self):
        ok = self.preflight("content-type,x-chainguard-authentication")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.headers["access-control-allow-origin"], "http://localhost:5173")
        self.assertEqual(self.preflight("x-evil-header").status_code, 400)

    def test_foreign_origin_gets_no_cors_grant(self):
        response = self.client.options("/api/governance/evaluate", headers={
            "Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
        self.assertNotIn("access-control-allow-origin", response.headers)

    def test_real_app_rejects_oversized_evaluation_body(self):
        response = self.client.post("/api/governance/evaluate", content=b"{" + b" " * (70 * 1024) + b"}",
                                    headers={"content-type": "application/json"})
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.headers["x-frame-options"], "DENY")
