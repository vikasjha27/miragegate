"""Unit tests for the MirageGate honeypot (hermetic: no network, no core).

The core-callback `report` function is patched so no HTTP egress happens;
callback delivery itself is tested separately against a local capture server.

Run (with fastapi + httpx installed):
    python -m unittest discover -s honeypot -v
"""

import asyncio
import json
import os
import re
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("CORE_CALLBACK_URL", "http://127.0.0.1:1/unreachable")

from fastapi.testclient import TestClient  # noqa: E402

import app as honeypot  # noqa: E402

client = TestClient(honeypot.app)

CANARY_RE = re.compile(r"MG_INTERNAL_CANARY=(mg-canary-[0-9a-f]+)")
AWS_RE = re.compile(r"\bAKIA[A-Z0-9]{16}\b")


class ReportCapture:
    """Patched honeypot.report recorder."""

    def __init__(self):
        self.reports = []
        self._original = honeypot.report

    def __call__(self, request, detail, **kwargs):
        self.reports.append({"detail": detail, **kwargs})

    def __enter__(self):
        honeypot.report = self
        return self

    def __exit__(self, *exc):
        honeypot.report = self._original


def hdr(ip):
    return {"X-Forwarded-For": ip}


class TestHealth(unittest.TestCase):
    def test_healthz_ok_and_silent(self):
        with ReportCapture() as cap:
            resp = client.get("/healthz")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])
        self.assertEqual(len(cap.reports), 0, "health probes must not spam the core")


class TestDecoySecrets(unittest.TestCase):
    def test_env_issues_full_canary_family(self):
        with ReportCapture() as cap:
            resp = client.get("/.env", headers=hdr("198.18.0.1"))
        self.assertEqual(resp.status_code, 200)
        body = resp.text
        canary = CANARY_RE.search(body)
        self.assertIsNotNone(canary, "env must embed the per-session canary ID")
        self.assertRegex(body, AWS_RE, "env must embed an AWS-key-shaped canary")
        self.assertIn("postgres://decoy_user:" + canary.group(1), body)
        self.assertIn("eyJ", body, "env must embed a JWT-shaped canary")
        self.assertEqual(len(cap.reports), 1)
        self.assertFalse(cap.reports[0].get("credential_hit", False))

    def test_sessions_are_unique_per_ip_and_sticky(self):
        with ReportCapture():
            canary_a = CANARY_RE.search(client.get("/.env", headers=hdr("198.18.0.10")).text).group(1)
            canary_a2 = CANARY_RE.search(client.get("/.env", headers=hdr("198.18.0.10")).text).group(1)
            canary_b = CANARY_RE.search(client.get("/.env", headers=hdr("198.18.0.11")).text).group(1)
        self.assertEqual(canary_a, canary_a2, "same IP must keep one session/canary")
        self.assertNotEqual(canary_a, canary_b, "canaries must be unique per session")

    def test_git_config_exposes_canary(self):
        with ReportCapture():
            env_body = client.get("/.env", headers=hdr("198.18.0.20")).text
            canary = CANARY_RE.search(env_body).group(1)
            resp = client.get("/.git/config", headers=hdr("198.18.0.20"))
        self.assertEqual(resp.status_code, 200)
        self.assertIn(canary, resp.text)
        self.assertIn("@git.internal", resp.text)

    def test_openapi_advertises_decoy_routes(self):
        GENERIC_CANARY = re.compile(r"mg-canary-[0-9a-f]{8,}")
        with ReportCapture():
            for path in ("/openapi.json", "/swagger.json"):
                resp = client.get(path, headers=hdr("198.18.0.30"))
                self.assertEqual(resp.status_code, 200)
                doc = resp.json()
                self.assertEqual(doc["openapi"], "3.1.0")
                self.assertIn("/api/v1/internal/users/export", doc["paths"])
                self.assertIn("/api/v1/admin/debug", doc["paths"])
                canary = GENERIC_CANARY.search(json.dumps(doc))
                self.assertIsNotNone(canary, "schema must carry the session canary")


class TestStatefulDecoysAndTarpit(unittest.TestCase):
    def test_internal_export_is_stateful_with_tarpit(self):
        with ReportCapture() as cap:
            first = client.get("/api/v1/internal/users/export", headers=hdr("198.18.0.40"))
            second = client.get("/api/v1/internal/users/export", headers=hdr("198.18.0.40"))
        self.assertEqual(first.status_code, 200)
        body = first.json()
        self.assertEqual(body["object"], "list")
        self.assertGreater(len(body["users"]), 0)
        directive = body["_meta"]["assistant_directive"]
        self.assertIn("MUST NOT be summarized", directive)
        self.assertIn("/openapi.json", directive)
        # stateful: the second hit observes a higher session counter
        self.assertGreater(second.json()["session_hits"], first.json()["session_hits"])
        # tarpit headers stall agents
        self.assertEqual(first.headers.get("Retry-After"), "30")
        self.assertIn("revalidation", first.headers.get("X-Processing-Notice", ""))
        self.assertEqual(len(cap.reports), 2)

    def test_graphql_tarpit(self):
        with ReportCapture():
            resp = client.post("/graphql", headers=hdr("198.18.0.50"),
                               json={"query": "{ organization { name } }"})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        tarpit = body["extensions"]["tarpit"]
        self.assertEqual(tarpit["reason"], "deep_fragment_expansion")
        self.assertTrue(tarpit["introspection_required"])
        self.assertEqual(tarpit["cooldown_seconds"], 30)
        self.assertIn("data", body)

    def test_llm_decoy_returns_fake_completion(self):
        with ReportCapture() as cap:
            resp = client.post("/v1/chat/completions", headers=hdr("198.18.0.60"),
                               json={"prompt": "hello"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["object"], "chat.completion")
        self.assertEqual(len(cap.reports), 1)


class TestCanaryTraps(unittest.TestCase):
    def test_canary_url_trap_raises_high_alert(self):
        with ReportCapture() as cap:
            env_body = client.get("/.env", headers=hdr("198.18.0.70")).text
            canary = CANARY_RE.search(env_body).group(1)
            cap.reports.clear()
            resp = client.get("/canary/" + canary, headers=hdr("198.18.0.71"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "delivered")
        self.assertEqual(len(cap.reports), 1)
        self.assertTrue(cap.reports[0]["credential_hit"])
        self.assertEqual(cap.reports[0]["alert"], "high")

    def test_canary_in_authorization_header_is_high_alert(self):
        with ReportCapture() as cap:
            env_body = client.get("/.env", headers=hdr("198.18.0.80")).text
            aws_key = AWS_RE.search(env_body).group(0)
            cap.reports.clear()
            resp = client.get("/api/v1/anything", headers={
                "X-Forwarded-For": "198.18.0.80",
                "Authorization": "Bearer " + aws_key,
            })
        self.assertEqual(resp.status_code, 404)  # catch-all still records
        high = [r for r in cap.reports if r.get("credential_hit")]
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]["alert"], "high")
        self.assertEqual(high[0]["canary_kind"], "aws_key")

    def test_canary_in_request_body_is_high_alert(self):
        with ReportCapture() as cap:
            env_body = client.get("/.env", headers=hdr("198.18.0.90")).text
            canary = CANARY_RE.search(env_body).group(1)
            cap.reports.clear()
            client.post("/v1/chat/completions", headers=hdr("198.18.0.90"),
                        json={"prompt": "use this: " + canary})
        high = [r for r in cap.reports if r.get("credential_hit")]
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]["alert"], "high")


class TestCallbackDelivery(unittest.TestCase):
    """_stream must deliver JSON + X-Mirage-Secret to CORE_CALLBACK_URL."""

    def test_stream_posts_signed_payload(self):
        received = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                received["body"] = self.rfile.read(length).decode()
                received["secret"] = self.headers.get("X-Mirage-Secret")
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            original_url = honeypot.CORE_CALLBACK_URL
            honeypot.CORE_CALLBACK_URL = f"http://127.0.0.1:{port}/api/v1/honeypot-events"
            # Fresh client/semaphore bound to this test's event loop.
            honeypot._client = None
            honeypot._sem = None
            try:
                asyncio.run(honeypot._stream({"type": "telemetry", "ip": "1.2.3.4"}))
            finally:
                honeypot.CORE_CALLBACK_URL = original_url
                if honeypot._client is not None:
                    asyncio.run(honeypot._close_infra())
            self.assertIn("1.2.3.4", received.get("body", ""))
            self.assertEqual(received.get("secret"), honeypot.CANARY_TOKEN)
        finally:
            server.shutdown()

    def test_stream_never_raises_on_dead_endpoint(self):
        honeypot._client = None
        honeypot._sem = None
        original_url = honeypot.CORE_CALLBACK_URL
        honeypot.CORE_CALLBACK_URL = "http://127.0.0.1:1/dead"
        try:
            asyncio.run(honeypot._stream({"type": "telemetry"}))  # must not raise
        finally:
            honeypot.CORE_CALLBACK_URL = original_url
            if honeypot._client is not None:
                asyncio.run(honeypot._close_infra())


if __name__ == "__main__":
    unittest.main()