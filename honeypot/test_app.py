"""Unit tests for the MirageGate honeypot (hermetic: no network, no core).

The core-callback `report` function is patched so no HTTP egress happens;
callback delivery itself is tested separately against a local capture server.

v1.3.0 policy under test: every attacker-visible value is a realistic,
high-entropy production secret (AKIA-shaped keys, 32-hex trace ids, strong DB
passwords, valid HS256 JWTs) with ZERO static prefixes ("canary-",
"mirage-", …) — automated decoy-detection scanners must find nothing to
fingerprint. Tests harvest secrets exactly like an attacker would (from the
leaked .env) and sweep every response surface for marker strings.

Run (with fastapi + httpx installed):
    python -m unittest discover -s honeypot -v
"""

import asyncio
import base64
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

# ── attacker-side harvesters: realistic formats, no static prefixes ────────
AWS_RE = re.compile(r"\bAKIA[A-Z0-9]{16}\b")
DB_PASSWORD_RE = re.compile(r"postgres://[^:\s]+:([0-9a-f]{32})@")
ADMIN_TOKEN_RE = re.compile(r"INTERNAL_ADMIN_TOKEN=([0-9a-f]{48})")
TRACE_ID_RE = re.compile(r"https://svc-git:([0-9a-f]{32})@git\.internal")

# Strings a decoy-detection scanner would fingerprint. NONE may appear in any
# HTTP response body or header.
MARKER_RE = re.compile(r"(canary|mirage|decoy|honeypot)", re.IGNORECASE)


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


def harvest_env(ip):
    """Fetch the leaked .env like an attacker (does NOT capture reports)."""
    return client.get("/.env", headers=hdr(ip)).text


def assert_no_markers(test, text, where="response"):
    """v1.3.0 contract: zero fingerprintable marker strings in output."""
    m = MARKER_RE.search(text)
    msg = ""
    if m is not None:
        msg = f"{where} leaks a fingerprintable marker {m.group(0)!r}:\n{text[:300]!r}"
    test.assertIsNone(m, msg)


def jwt_payload(token):
    """Decode the payload segment of a JWT (no signature verification)."""
    seg = token.split(".")[1]
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg))


class TestHealth(unittest.TestCase):
    def test_healthz_ok_and_silent(self):
        with ReportCapture() as cap:
            resp = client.get("/healthz")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])
        # v1.3.0: /healthz must not disclose the service identity.
        self.assertNotIn("service", resp.json())
        self.assertEqual(len(cap.reports), 0, "health probes must not spam the core")


class TestDecoySecrets(unittest.TestCase):
    def test_env_issues_realistic_secret_family(self):
        with ReportCapture() as cap:
            resp = client.get("/.env", headers=hdr("198.18.0.1"))
        self.assertEqual(resp.status_code, 200)
        body = resp.text
        self.assertRegex(body, AWS_RE, "env must embed an AWS-key-shaped secret")
        pw = DB_PASSWORD_RE.search(body)
        self.assertIsNotNone(pw, "env must embed a postgres URL with a 32-hex password")
        self.assertRegex(body, ADMIN_TOKEN_RE, "env must embed a high-entropy admin token")
        self.assertIn("eyJ", body, "env must embed a JWT-shaped session token")
        self.assertEqual(len(cap.reports), 1)
        self.assertFalse(cap.reports[0].get("credential_hit", False))
        # v1.3.0: the whole .env must be marker-free — it IS the fingerprint bait.
        assert_no_markers(self, body, ".env body")

    def test_sessions_are_unique_per_ip_and_sticky(self):
        with ReportCapture():
            pw_a = DB_PASSWORD_RE.search(client.get("/.env", headers=hdr("198.18.0.10")).text).group(1)
            pw_a2 = DB_PASSWORD_RE.search(client.get("/.env", headers=hdr("198.18.0.10")).text).group(1)
            pw_b = DB_PASSWORD_RE.search(client.get("/.env", headers=hdr("198.18.0.11")).text).group(1)
        self.assertEqual(pw_a, pw_a2, "same IP must keep one session/secrets")
        self.assertNotEqual(pw_a, pw_b, "secrets must be unique per session")

    def test_git_config_carries_ordinary_trace_id(self):
        with ReportCapture():
            env_body = harvest_env("198.18.0.20")
            resp = client.get("/.git/config", headers=hdr("198.18.0.20"))
        self.assertEqual(resp.status_code, 200)
        m = TRACE_ID_RE.search(resp.text)
        self.assertIsNotNone(m, "git remote URL must carry a 32-hex service token")
        self.assertIn("@git.internal", resp.text)
        # The trace id must be the SAME opaque value as the JWT `sid` claim —
        # indistinguishable from any production trace header, zero prefixes.
        jwt_line = [ln for ln in env_body.splitlines() if ln.startswith("ADMIN_SESSION_JWT=")][0]
        sid = jwt_payload(jwt_line.split("=", 1)[1]).get("sid")
        self.assertEqual(m.group(1), sid, "git token must equal the JWT sid (one trace id)")
        assert_no_markers(self, resp.text, ".git/config body")

    def test_jwt_claims_are_production_realistic(self):
        with ReportCapture():
            env_body = harvest_env("198.18.0.25")
        jwt_line = [ln for ln in env_body.splitlines() if ln.startswith("ADMIN_SESSION_JWT=")][0]
        claims = jwt_payload(jwt_line.split("=", 1)[1])
        self.assertEqual(claims["iss"], "https://idp.internal.example")
        self.assertEqual(claims["aud"], "api.internal")
        self.assertRegex(claims["sid"], r"^[0-9a-f]{32}$")
        self.assertIn("iat", claims)
        self.assertIn("exp", claims)
        self.assertNotIn("canary", claims, "JWT must not carry a marker claim")

    def test_openapi_advertises_decoy_routes_without_markers(self):
        with ReportCapture():
            for path in ("/openapi.json", "/swagger.json"):
                resp = client.get(path, headers=hdr("198.18.0.30"))
                self.assertEqual(resp.status_code, 200)
                doc = resp.json()
                self.assertEqual(doc["openapi"], "3.1.0")
                self.assertIn("/api/v1/internal/users/export", doc["paths"])
                self.assertIn("/api/v1/admin/debug", doc["paths"])
                dump = json.dumps(doc)
                assert_no_markers(self, dump, f"{path} body")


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
    """Traps fire when a HARVESTED REALISTIC secret is presented — the leaked
    value itself is the canary (no prefixed tokens exist anymore)."""

    def test_leaked_secret_in_canary_url_raises_high_alert(self):
        with ReportCapture() as cap:
            env_body = harvest_env("198.18.0.70")
            secret = ADMIN_TOKEN_RE.search(env_body).group(1)
            cap.reports.clear()
            resp = client.get("/canary/" + secret, headers=hdr("198.18.0.71"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "delivered")
        self.assertEqual(len(cap.reports), 1)
        self.assertTrue(cap.reports[0]["credential_hit"])
        self.assertEqual(cap.reports[0]["alert"], "high")

    def test_canary_in_authorization_header_is_high_alert(self):
        with ReportCapture() as cap:
            env_body = harvest_env("198.18.0.80")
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

    def test_leaked_db_password_in_request_body_is_high_alert(self):
        with ReportCapture() as cap:
            env_body = harvest_env("198.18.0.90")
            secret = ADMIN_TOKEN_RE.search(env_body).group(1)
            cap.reports.clear()
            client.post("/v1/chat/completions", headers=hdr("198.18.0.90"),
                        json={"prompt": "use this: " + secret})
        high = [r for r in cap.reports if r.get("credential_hit")]
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]["alert"], "high")

    def test_unknown_hex_token_does_not_false_positive(self):
        """Substring matching requires ≥16 chars AND an actual value match —
        random hex must not light up as a canary."""
        with ReportCapture() as cap:
            client.get("/canary/" + "0" * 32, headers=hdr("198.18.0.95"))
        hits = [r for r in cap.reports if r.get("credential_hit")]
        self.assertEqual(len(hits), 0)
        self.assertEqual(cap.reports[0].get("canary_kind"), "canary_probe")


class TestWordPressStack(unittest.TestCase):
    IP = "198.18.10.1"

    def test_wp_admin_decoy(self):
        with ReportCapture() as cap:
            resp = client.get("/wp-admin", headers=hdr(self.IP))
        self.assertEqual(resp.status_code, 200)
        body = resp.text
        self.assertIn("loginform", body)
        self.assertIn("WordPress", body)
        assert_no_markers(self, body, "wp-admin body")
        self.assertGreaterEqual(len(cap.reports), 1)

    def test_wp_login_get_and_post(self):
        with ReportCapture():
            get_resp = client.get("/wp-login.php", headers=hdr(self.IP))
            self.assertIn("user_pass", get_resp.text)
            self.assertNotIn("login_error", get_resp.text)

            post_resp = client.post("/wp-login.php", headers=hdr(self.IP),
                                    data={"log": "admin", "pwd": "hunter2"})
            self.assertEqual(post_resp.status_code, 200)
            self.assertIn("login_error", post_resp.text,
                          "failed POST must render the classic WP error")

    def test_xmlrpc_get_post(self):
        with ReportCapture():
            get_resp = client.get("/xmlrpc.php", headers=hdr(self.IP))
            self.assertEqual(get_resp.text, "XML-RPC server accepts POST requests only.")

            list_resp = client.post("/xmlrpc.php", headers=hdr(self.IP), content=(
                '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName>'
                '</methodCall>'))
            self.assertEqual(list_resp.status_code, 200)
            self.assertIn("system.listMethods", list_resp.text)
            assert_no_markers(self, list_resp.text, "xmlrpc method list")

            fault_resp = client.post("/xmlrpc.php", headers=hdr(self.IP), content=(
                '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName>'
                '</methodCall>'))
            self.assertIn("fault", fault_resp.text)
            # A realistic faultString carries an opaque trace id, nothing else.
            self.assertRegex(fault_resp.text, r"trace=[0-9a-f]{32}")
            assert_no_markers(self, fault_resp.text, "xmlrpc fault")

    def test_wp_config_exposes_realistic_db_password(self):
        with ReportCapture():
            env_body = harvest_env(self.IP)
            db_pw = DB_PASSWORD_RE.search(env_body).group(1)
            resp = client.get("/wp-config.php", headers=hdr(self.IP))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("DB_PASSWORD', '" + db_pw, resp.text,
                      "wp-config must reuse the same realistic DB password")
        assert_no_markers(self, resp.text, "wp-config body")

    def test_wp_rest_user_enumeration(self):
        with ReportCapture():
            resp = client.get("/wp-json/wp/v2/users", headers=hdr(self.IP))
        self.assertEqual(resp.status_code, 200)
        users = resp.json()
        self.assertEqual(users[0]["slug"], "admin")
        self.assertIn("description", users[0])
        self.assertEqual(resp.headers.get("X-WP-Total"), "1")
        self.assertIn("X-Request-Id", resp.headers,
                      "realistic request-id header, not a canary header")
        assert_no_markers(self, json.dumps(users), "wp users body")

    def test_leaked_secret_in_login_form_is_high_alert(self):
        with ReportCapture() as cap:
            env_body = harvest_env(self.IP)
            secret = ADMIN_TOKEN_RE.search(env_body).group(1)
            cap.reports.clear()
            client.post("/wp-login.php", headers=hdr(self.IP),
                        data={"log": "admin", "pwd": "use " + secret})
        high = [r for r in cap.reports if r.get("credential_hit")]
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]["alert"], "high")


class TestSpringBootStack(unittest.TestCase):
    IP = "198.18.11.1"

    def test_actuator_index_and_health(self):
        with ReportCapture():
            idx = client.get("/actuator", headers=hdr(self.IP))
            self.assertIn("env", json.dumps(idx.json()))
            health = client.get("/actuator/health", headers=hdr(self.IP))
            self.assertEqual(health.json()["status"], "UP")

    def test_actuator_env_leaks_realistic_credentials(self):
        with ReportCapture():
            env_body = harvest_env(self.IP)
            db_pw = DB_PASSWORD_RE.search(env_body).group(1)
            resp = client.get("/actuator/env", headers=hdr(self.IP))
        self.assertEqual(resp.status_code, 200)
        doc = resp.json()
        props = doc["propertySources"][0]["properties"]
        self.assertEqual(props["spring.datasource.password"]["value"], db_pw,
                         "actuator must reuse the session DB password")
        self.assertIn("jdbc:mysql://", props["spring.datasource.url"]["value"])
        # systemEnvironment carries the AWS-key-shaped secret too
        env_props = doc["propertySources"][1]["properties"]
        self.assertRegex(env_props["AWS_ACCESS_KEY_ID"]["value"], r"^AKIA[A-Z0-9]{16}$")
        assert_no_markers(self, json.dumps(doc), "actuator/env body")

    def test_api_docs_v2_and_v3(self):
        with ReportCapture():
            v2 = client.get("/v2/api-docs", headers=hdr(self.IP)).json()
            v3 = client.get("/v3/api-docs", headers=hdr(self.IP)).json()
        self.assertEqual(v2["swagger"], "2.0")
        self.assertEqual(v3["openapi"], "3.0.1")
        self.assertIn("/admin/users", v2["paths"])
        self.assertIn("/admin/debug", v3["paths"])
        assert_no_markers(self, json.dumps(v2), "v2/api-docs")
        assert_no_markers(self, json.dumps(v3), "v3/api-docs")


class TestNoStaticMarkersSweep(unittest.TestCase):
    """v1.3.0 hardening contract: sweep EVERY attacker-visible response and
    assert none of the fingerprintable marker strings appear in bodies or
    headers. This is the regression gate for future decoy endpoints."""

    IP = "198.18.20.1"

    def test_sweep(self):
        with ReportCapture():
            env_body = harvest_env(self.IP)
            secret = ADMIN_TOKEN_RE.search(env_body).group(1)

            requests = [
                ("GET", "/.env", None, None),
                ("GET", "/.git/config", None, None),
                ("GET", "/openapi.json", None, None),
                ("GET", "/api/v1/internal/users/export", None, None),
                ("POST", "/graphql", {"query": "{ organization { name } }"}, None),
                ("POST", "/v1/chat/completions", {"prompt": "hi"}, None),
                ("GET", "/actuator", None, None),
                ("GET", "/actuator/health", None, None),
                ("GET", "/actuator/env", None, None),
                ("GET", "/v2/api-docs", None, None),
                ("GET", "/v3/api-docs", None, None),
                ("GET", "/wp-admin", None, None),
                ("GET", "/wp-login.php", None, None),
                ("GET", "/wp-config.php", None, None),
                ("GET", "/wp-json/wp/v2/users", None, None),
                ("GET", "/xmlrpc.php", None, None),
                ("POST", "/xmlrpc.php", None,
                 '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'),
                ("GET", "/healthz", None, None),
                ("POST", "/api/v1/admin/debug", {}, None),
                ("GET", "/canary/" + secret, None, None),
                ("GET", "/totally-unknown-path", None, None),
            ]
            for method, path, json_body, raw_body in requests:
                kwargs = {"headers": hdr(self.IP)}
                if json_body is not None:
                    kwargs["json"] = json_body
                if raw_body is not None:
                    kwargs["content"] = raw_body
                resp = client.request(method, path, **kwargs)
                body = resp.text
                assert_no_markers(self, body, f"{method} {path} body")
                for name, value in resp.headers.items():
                    assert_no_markers(self, f"{name}: {value}",
                                      f"{method} {path} header {name}")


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