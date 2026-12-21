"""Unit tests for the ARTEX simulator (stdlib only — no network, no files).

Run: python3 -m unittest discover -s scripts -v
"""

import importlib.util
import json
import os
import unittest
from datetime import datetime, timezone

_MODULE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "simulate_artex.py")


def _load_simulator():
    spec = importlib.util.spec_from_file_location("simulate_artex", _MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sim = _load_simulator()


class TestFingerprints(unittest.TestCase):
    def test_human_and_agent_fingerprints_differ(self):
        # Different UA family AND different header order → different ActorKeys.
        self.assertNotEqual(sim.HUMAN_UA, sim.AGENT_UA)
        self.assertNotEqual(sim.HUMAN_HEADER_ORDER, sim.AGENT_HEADER_ORDER)
        self.assertNotIn(sim.HUMAN_IP, sim.AGENT_IPS)

    def test_agent_rotates_six_unique_ips(self):
        self.assertEqual(len(sim.AGENT_IPS), 6)
        self.assertEqual(len(set(sim.AGENT_IPS)), 6)

    def test_human_is_single_source(self):
        # Legitimate traffic must come from ONE IP to stay under velocity.
        self.assertIsInstance(sim.HUMAN_IP, str)


class TestNginxLogLine(unittest.TestCase):
    def setUp(self):
        self.ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)

    def test_valid_json_with_ordered_keys(self):
        line = sim.nginx_log_line(self.ts, "203.0.113.10", "GET", "/openapi.json",
                                  404, sim.AGENT_UA, sim.AGENT_HEADER_ORDER)
        parsed = json.loads(line)
        keys = list(parsed.keys())
        self.assertEqual(keys[:6], ["remote_addr", "time_local", "request_method",
                                    "request_uri", "status", "body_bytes_sent"])
        # http_* keys appear in the fingerprint's wire order.
        http_keys = [k for k in keys if k.startswith("http_")]
        expected = ["http_" + h.replace("-", "_") for h in sim.AGENT_HEADER_ORDER]
        self.assertEqual(http_keys, expected)
        self.assertEqual(parsed["remote_addr"], "203.0.113.10")
        self.assertEqual(parsed["status"], 404)

    def test_time_local_format_parses(self):
        line = json.loads(sim.nginx_log_line(self.ts, "1.2.3.4", "GET", "/", 200,
                                             sim.HUMAN_UA, sim.HUMAN_HEADER_ORDER))
        # Nginx time_local layout consumed by the core ingestor.
        parsed = datetime.strptime(line["time_local"], "%d/%b/%Y:%H:%M:%S %z")
        self.assertEqual(parsed, self.ts)

    def test_header_order_controls_fingerprint_order(self):
        line_a = json.loads(sim.nginx_log_line(self.ts, "1.1.1.1", "GET", "/", 200,
                                               sim.AGENT_UA, ["user-agent", "host"]))
        line_b = json.loads(sim.nginx_log_line(self.ts, "2.2.2.2", "GET", "/", 200,
                                               sim.AGENT_UA, ["host", "user-agent"]))
        keys_a = [k for k in line_a if k.startswith("http_")]
        keys_b = [k for k in line_b if k.startswith("http_")]
        self.assertNotEqual(keys_a, keys_b)


class TestAgentSteps(unittest.TestCase):
    def test_scenario_covers_all_scoring_factors(self):
        steps = sim.build_agent_steps()
        names = [s["name"] for s in steps]
        # +15 recon
        for probe in ("recon-openapi", "recon-env", "recon-swagger"):
            self.assertIn(probe, names)
        # +25 cadence pair (probe then mutated prompt)
        self.assertIn("llm-probe", names)
        self.assertIn("llm-cadence", names)
        # +30 mutation classes: SQLi + SSTI (+ traversal escalation)
        self.assertIn("mutate-sqli", names)
        self.assertIn("mutate-ssti", names)
        self.assertIn("mutate-traversal", names)
        # diversion + canary trigger
        self.assertIn("divert-internal", names)
        self.assertIn("divert-graphql", names)
        self.assertIn("canary-trap", names)

    def test_mutations_target_same_llm_route(self):
        steps = sim.build_agent_steps()
        mutations = [s for s in steps if s["name"].startswith("mutate-")]
        self.assertGreaterEqual(len(mutations), 2)
        self.assertEqual(len({s["path"] for s in mutations}), 1)
        self.assertEqual(mutations[0]["path"], "/v1/chat/completions")

    def test_payloads_carry_exploit_signatures(self):
        steps = {s["name"]: s for s in sim.build_agent_steps()}
        # URL-encoded SQLi / SSTI / traversal payloads (raw and decoded both
        # match the core's detection signatures).
        self.assertIn("%27", steps["mutate-sqli"]["query"])
        self.assertIn("%7B%7B", steps["mutate-ssti"]["query"])
        self.assertIn("..%2F", steps["mutate-traversal"]["query"])

    def test_every_step_has_required_fields(self):
        for step in sim.build_agent_steps():
            for field in ("name", "method", "path", "query", "status", "live", "note"):
                self.assertIn(field, step, f"step {step.get('name')} missing {field}")


class TestCanaryExtraction(unittest.TestCase):
    """v1.3.0: decoys embed realistic secrets, no prefixed canary tokens.
    Harvest order: AWS access key, then the DB password from the URL."""

    def test_extracts_aws_key_first(self):
        body = (
            "DATABASE_URL=postgres://app_prod:0123456789abcdef0123456789abcdef@db.internal:5432/production\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        )
        self.assertEqual(sim.extract_canary(body), "AKIAIOSFODNN7EXAMPLE")

    def test_falls_back_to_db_password(self):
        body = "DATABASE_URL=postgres://app_prod:7f3a9c2e5b8d41f6a0c3e7d9b2f41864@db.internal:5432/x\n"
        self.assertEqual(
            sim.extract_canary(body), "7f3a9c2e5b8d41f6a0c3e7d9b2f41864")

    def test_no_prefixed_canary_patterns_exist(self):
        # The old marker-based harvesters are gone on purpose.
        self.assertIsNone(sim.extract_canary("MG_INTERNAL_CANARY=mg-canary-deadbeef"))
        self.assertIsNone(sim.extract_canary("x mg-canary-abc12345 y"))

    def test_no_canary_returns_none(self):
        self.assertIsNone(sim.extract_canary("nothing interesting here"))
        self.assertIsNone(sim.extract_canary(""))
        self.assertIsNone(sim.extract_canary(None))


class TestLogWriter(unittest.TestCase):
    def test_writes_flushed_lines(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "access.log")
            writer = sim.LogWriter(path, quiet=True)
            ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
            writer.write(ts, "1.2.3.4", "GET", "/", 200,
                         sim.AGENT_UA, sim.AGENT_HEADER_ORDER)
            writer.write(ts, "1.2.3.4", "GET", "/x", 404,
                         sim.AGENT_UA, sim.AGENT_HEADER_ORDER)
            writer.close()
            with open(path, encoding="utf-8") as fh:
                lines = [json.loads(l) for l in fh if l.strip()]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["request_uri"], "/")


if __name__ == "__main__":
    unittest.main()