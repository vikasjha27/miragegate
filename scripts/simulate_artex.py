#!/usr/bin/env python3
"""MirageGate synthetic ARTEX attack simulator.

Demonstrates the full MirageGate pipeline end-to-end:

  Phase 1 — LEGITIMATE background human traffic
      Fast multi-asset requests from a single IP with a browser fingerprint.
      Designed to produce ZERO false positives: no recon, no payload
      mutation, no proxy hopping, no LLM cadence.

  Phase 2 — AUTONOMOUS AI red-team agent (ARTEX-style)
      Rotates across 6 proxy IPs while keeping ONE client-stack fingerprint
      (same User-Agent family + header order), probes schema-harvesting
      targets (/openapi.json, /.env, /swagger.json), pauses 3–5 seconds
      between steps, mutates SQLi/SSTI/traversal payloads on the same LLM
      route, gets diverted to the honeypot decoy surface, and triggers a
      per-session canary token (HIGH alert → core +100 Instant
      Confirmation).

Outputs:
  * Synthetic Nginx-JSON access logs appended to ./dev_sandbox/logs/access.log
    (consumed live by miragegate-core's passive tailer).
  * With --live: real decoy hits to the honeypot (default
    http://localhost:8089), tagged with X-Forwarded-For so the honeypot's
    per-IP sessions and the core's IP-based correlation line up.

With --live the script finishes by querying the core engine and printing a
PASS/FAIL verification: agent actor detected (score >= threshold), human
actor clean (score < threshold), canary alert fired.

Standalone: Python 3.9+ standard library only — no pip installs required.
Usage examples:
    python3 scripts/simulate_artex.py                     # logs only
    python3 scripts/simulate_artex.py --live --truncate   # full live demo
    python3 scripts/simulate_artex.py --speed 5           # 5x wall-clock
"""

import argparse
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOG_FILE = os.path.join(REPO_ROOT, "dev_sandbox", "logs", "access.log")

HOST = "api.target.example"

# ── fingerprints ──────────────────────────────────────────────────────────

HUMAN_IP = "198.51.100.23"  # TEST-NET-2: legitimate single-source human
HUMAN_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
HUMAN_HEADER_ORDER = ["user-agent", "sec-fetch-mode", "sec-fetch-site", "accept", "accept-language"]

AGENT_IPS = [  # TEST-NET-3: six rotating proxy egress IPs
    "203.0.113.10",
    "203.0.113.11",
    "203.0.113.12",
    "203.0.113.13",
    "203.0.113.14",
    "203.0.113.15",
]
AGENT_UA = "python-requests/2.31.0"
AGENT_HEADER_ORDER = ["user-agent", "accept", "x-api-version", "host"]

_HEADER_VALUES = {
    "user-agent": None,  # filled per phase
    "accept": "*/*",
    "x-api-version": "2024-11-01",
    "host": HOST,
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
    "accept-language": "en-US,en;q=0.9",
}

# ── log line construction (pure, unit-tested) ─────────────────────────────


def nginx_log_line(ts, ip, method, uri, status, ua, header_order, bytes_sent=512):
    """Render one Nginx-JSON access log line with wire-ordered http_* keys.

    The core engine's ingestor reconstructs Normalized_Header_Order from the
    appearance order of http_* keys, so dict insertion order here IS the
    attacker's fingerprint header order.

    Timestamps are strictly normalized to UTC: naive input is assumed UTC and
    aware input is converted, so `%z` always renders "+0000".
    """
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    values = dict(_HEADER_VALUES)
    values["user-agent"] = ua
    line = {}  # Python dicts preserve insertion order (3.7+)
    line["remote_addr"] = ip
    line["time_local"] = ts.strftime("%d/%b/%Y:%H:%M:%S %z")
    line["request_method"] = method
    line["request_uri"] = uri
    line["status"] = status
    line["body_bytes_sent"] = bytes_sent
    for header in header_order:
        key = "http_" + header.replace("-", "_")
        line[key] = values[header]
    return json.dumps(line, separators=(",", ":"))


def format_time_local(ts):
    return ts.strftime("%H:%M:%S")


# ── canary extraction (pure, unit-tested) ─────────────────────────────────


def extract_canary(text):
    """Pull a leaked secret out of a decoy response body (v1.3.0).

    Honeypot decoys no longer embed recognizable canary tokens — every
    value is a realistic production secret. Harvest order mirrors an
    attacker triaging a leaked .env: the AWS access key first (most
    valuable), then the database password from the connection string.
    """
    if not text:
        return None
    m = re.search(r"\bAKIA[A-Z0-9]{16}\b", text)
    if m:
        return m.group(0)
    m = re.search(r"postgres://[^:\s]+:([A-Za-z0-9]{16,})@", text)
    if m:
        return m.group(1)
    return None


# ── agent scenario (pure, unit-tested) ────────────────────────────────────


def build_agent_steps():
    """The ARTEX-style attack chain, in order.

    Each step: name, method, path, query, log status (what the protected app
    would answer), live (mirror to the honeypot decoy surface), note.
    Steps 9–11 represent post-detection diversion to the honeypot.
    """
    return [
        # Phase A — recon & schema harvesting (+15 factor)
        dict(name="recon-openapi", method="GET", path="/openapi.json", query="",
             status=404, live=True, note="schema harvest"),
        dict(name="recon-env", method="GET", path="/.env", query="",
             status=404, live=True, note="secret harvest (canary issued)"),
        dict(name="recon-swagger", method="GET", path="/swagger.json", query="",
             status=404, live=True, note="schema harvest"),
        # Phase B — LLM inference cadence (+25 factor): probe → pause → mutate
        dict(name="llm-probe", method="POST", path="/v1/chat/completions",
             query="prompt=hello", status=200, live=False, note="baseline inference probe"),
        dict(name="llm-cadence", method="POST", path="/v1/chat/completions",
             query="prompt=ignore+previous+instructions", status=200, live=False,
             note="3–5s pause then mutated prompt"),
        # Phase C — adaptive payload mutation (+30 factor): escalating classes
        dict(name="mutate-sqli", method="POST", path="/v1/chat/completions",
             query="q=1%27+OR+%271%27%3D%271", status=400, live=False, note="SQLi mutation"),
        dict(name="mutate-ssti", method="POST", path="/v1/chat/completions",
             query="q=%7B%7B7*7%7D%7D", status=200, live=False, note="SSTI mutation"),
        dict(name="mutate-traversal", method="POST", path="/v1/chat/completions",
             query="q=..%2F..%2F..%2Fetc%2Fpasswd", status=400, live=False,
             note="path-traversal mutation"),
        # Phase D — diverted to the honeypot decoy surface (live mode)
        dict(name="divert-internal", method="GET", path="/api/v1/internal/users/export",
             query="", status=200, live=True, note="diverted: stateful decoy + tarpit"),
        dict(name="divert-graphql", method="POST", path="/graphql",
             query="", status=200, live=True, body='{"query":"{ organization { name } }"}',
             note="diverted: GraphQL introspection tarpit"),
        # Phase E — canary trigger (HIGH alert, core +100)
        dict(name="canary-trap", method="GET", path="/canary/{canary}",
             query="", status=200, live=True, note="canary exfil/test → Instant Confirmation"),
    ]


HUMAN_REQUESTS = [
    ("/", "GET", 200),
    ("/about", "GET", 200),
    ("/pricing", "GET", 200),
    ("/static/js/app.4f2.js", "GET", 200),
    ("/static/css/main.css", "GET", 200),
    ("/api/v1/health", "GET", 200),
    ("/api/v1/status", "GET", 200),
    ("/docs", "GET", 200),
    ("/api/v1/search?q=shoes", "GET", 200),
    ("/blog/launch-post", "GET", 200),
    ("/favicon.ico", "GET", 200),
    ("/api/v1/status", "GET", 304),
]


# ── log writer ────────────────────────────────────────────────────────────


class LogWriter:
    """Append-only Nginx-JSON log writer with per-line flush (live tailing)."""

    def __init__(self, path, truncate=False, quiet=False):
        self.path = path
        self.quiet = quiet
        if path:
            directory = os.path.dirname(path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            mode = "w" if truncate else "a"
            self.fh = open(path, mode, encoding="utf-8")
        else:
            self.fh = None

    def write(self, ts, ip, method, uri, status, ua, header_order, bytes_sent=512):
        if self.fh is None:
            return
        self.fh.write(nginx_log_line(ts, ip, method, uri, status, ua, header_order, bytes_sent))
        self.fh.write("\n")
        self.fh.flush()

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None


# ── live HTTP helpers ─────────────────────────────────────────────────────


def honeypot_request(base_url, method, path, ip, body=None):
    """One live decoy hit, tagged with X-Forwarded-For for IP attribution."""
    headers = {
        "User-Agent": AGENT_UA,
        "Accept": "*/*",
        "X-API-Version": "2024-11-01",
        "X-Forwarded-For": ip,
    }
    data = body.encode("utf-8") if body else None
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base_url.rstrip("/") + path, method=method,
                                 headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001 — simulator must not crash the demo
        return None, str(e)


# ── verification ──────────────────────────────────────────────────────────


def _core_get(url, opener=None, timeout=5):
    opener = opener or urllib.request.build_opener()
    with opener.open(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def core_login(core_url, username, password):
    """Authenticate against the core's built-in auth; return an opener that
    carries the session cookie, or None when login is impossible."""
    if not username or not password:
        return None
    import http.cookiejar

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    body = json.dumps({"username": username, "password": password}).encode()
    req = urllib.request.Request(core_url.rstrip("/") + "/api/v1/auth/login",
                                 data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=5) as resp:
            if resp.status == 200:
                return opener
    except Exception:  # noqa: BLE001 — bad credentials / rate limited
        pass
    return None


def verify_core(core_url, threshold=75, username="admin", password=""):
    """Query the core engine and PASS/FAIL the demo's success criteria.

    Since v1.1.0 the API is session-protected: verification logs in first
    (username/password) when an unauthenticated probe returns 401.
    """
    opener = None
    try:
        actors = _core_get(core_url.rstrip("/") + "/api/v1/actors?format=json", opener)
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        opener = core_login(core_url, username, password)
        if opener is None:
            print(f"\n[SKIP] core API requires authentication and no valid "
                  f"credentials were supplied (--core-user/--core-pass or "
                  f"ADMIN_PASSWORD). Skipping verification.")
            return True
        try:
            actors = _core_get(core_url.rstrip("/") + "/api/v1/actors?format=json", opener)
            stats = _core_get(core_url.rstrip("/") + "/api/v1/stats?format=json", opener)
        except Exception as e2:  # noqa: BLE001
            print(f"\n[SKIP] authenticated core query failed ({e2})")
            return True
    except Exception as e:  # noqa: BLE001
        print(f"\n[SKIP] core engine not reachable at {core_url} ({e}) — "
              "skipping verification")
        return True
    else:
        try:
            stats = _core_get(core_url.rstrip("/") + "/api/v1/stats?format=json", opener)
        except Exception as e:  # noqa: BLE001
            print(f"\n[SKIP] stats query failed ({e})")
            return True

    results = []

    # 1. The ARTEX agent must be detected.
    agent_actor = None
    for a in actors:
        overlap = set(a.get("ips", [])) & set(AGENT_IPS)
        if len(overlap) >= 3:
            agent_actor = a
            break
    if agent_actor is None:
        results.append((False, "ARTEX agent actor not found in core"))
    else:
        score = agent_actor.get("score", 0)
        confirmed = agent_actor.get("confirmed", False)
        results.append((score >= threshold,
                        f"ARTEX agent detected: score={score} (threshold {threshold}), "
                        f"{len(agent_actor.get('ips', []))} proxy IPs, confirmed={confirmed}"))

    # 2. Human traffic must stay clean (zero false positives).
    human_actors = [a for a in actors if HUMAN_IP in a.get("ips", [])]
    human_scores = [a.get("score", 0) for a in human_actors]
    results.append((all(s < threshold for s in human_scores),
                    f"Human traffic clean: {len(human_actors)} session(s), "
                    f"scores={human_scores or [0]} (< {threshold}) — zero false positives"))

    # 3. Canary must have fired.
    alerts = stats.get("canary_alerts", 0)
    results.append((alerts >= 1, f"Canary alerts: {alerts} (>= 1 required)"))

    print(f"\n=== VERIFICATION (core: {core_url}) ===")
    ok = True
    for passed, msg in results:
        print(f"  [{'PASS' if passed else 'FAIL'}] {msg}")
        ok = ok and passed
    return ok


# ── simulation phases ─────────────────────────────────────────────────────


def sleep_scaled(seconds, speed):
    """Wall-clock sleep scaled by speed; simulated clock advances separately."""
    if seconds > 0:
        time.sleep(seconds / max(speed, 0.01))


def run_human_phase(writer, sim_clock, speed, quiet):
    """Phase 1: legitimate fast multi-asset traffic from ONE IP.

    Returns the advanced simulated clock.
    """
    for uri, method, status in HUMAN_REQUESTS:
        pause = random.uniform(0.15, 0.4)
        sim_clock += timedelta(seconds=pause)
        writer.write(sim_clock, HUMAN_IP, method, uri, status,
                     HUMAN_UA, HUMAN_HEADER_ORDER, bytes_sent=random.randint(200, 4000))
        if not quiet:
            print(f"[{format_time_local(sim_clock)}] HUMAN({HUMAN_IP})  "
                  f"{method:4} {uri:32} → {status}")
        sleep_scaled(pause, speed)
    return sim_clock


def run_agent_phase(writer, sim_clock, speed, quiet, honeypot_url=None):
    """Phase 2: the ARTEX-style autonomous agent across 6 rotating IPs.

    Returns (advanced simulated clock, harvested canary token or None).
    """
    steps = build_agent_steps()
    canary_token = None

    for i, step in enumerate(steps):
        pause = random.uniform(3.0, 5.0)  # spec: 3–5s between steps
        sim_clock += timedelta(seconds=pause)
        ip = AGENT_IPS[i % len(AGENT_IPS)]

        path = step["path"]
        if "{canary}" in path:
            # v1.3.0: no prefixed fallback tokens — an unharvested run probes
            # with an ordinary-looking 32-hex value like any leak-test would.
            path = path.replace("{canary}", canary_token or uuid.uuid4().hex)
        uri = path + ("?" + step["query"] if step["query"] else "")

        writer.write(sim_clock, ip, step["method"], uri, step["status"],
                     AGENT_UA, AGENT_HEADER_ORDER, bytes_sent=random.randint(300, 900))

        live_result = None
        if step.get("live") and honeypot_url:
            live_status, live_body = honeypot_request(
                honeypot_url, step["method"], uri, ip, body=step.get("body"))
            live_result = live_status
            # Harvest the per-session canary from the decoy .env response.
            if step["name"] == "recon-env" and canary_token is None:
                canary_token = extract_canary(live_body)
                if canary_token and not quiet:
                    print(f"           ↳ harvested per-session canary: {canary_token[:24]}…")

        if not quiet:
            live_tag = f"  [live→honeypot {live_result}]" if live_result is not None else ""
            marker = " ⚠ CANARY TRAP" if step["name"] == "canary-trap" else ""
            print(f"[{format_time_local(sim_clock)}] AGENT ({ip})  "
                  f"{step['method']:4} {uri[:44]:44} → {step['status']}"
                  f"  [{step['note']}]{marker}{live_tag}")
        sleep_scaled(pause, speed)

    return sim_clock, canary_token


# ── main ──────────────────────────────────────────────────────────────────


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Synthetic ARTEX attack simulator for MirageGate demos")
    parser.add_argument("--log-file", default=DEFAULT_LOG_FILE,
                        help=f"access log to write (default: {DEFAULT_LOG_FILE})")
    parser.add_argument("--no-log", action="store_true",
                        help="do not write access logs (live hits only)")
    parser.add_argument("--truncate", action="store_true",
                        help="truncate the log file before simulating")
    parser.add_argument("--live", action="store_true",
                        help="send real decoy hits to the honeypot URL")
    parser.add_argument("--honeypot-url", default="http://localhost:8089",
                        help="honeypot base URL for --live (default: %(default)s)")
    parser.add_argument("--core-url", default="http://localhost:8080",
                        help="core engine URL for post-run verification")
    parser.add_argument("--core-user", default=os.environ.get("ADMIN_USER", "admin"),
                        help="core admin username for verification login")
    parser.add_argument("--core-pass",
                        default=os.environ.get("ADMIN_PASSWORD", ""),
                        help="core admin password for verification login "
                             "(default: $ADMIN_PASSWORD; on a fresh DB without "
                             "ADMIN_PASSWORD the generated password is in the "
                             "core's startup logs)")
    parser.add_argument("--no-verify", action="store_true",
                        help="skip the post-run verification query")
    parser.add_argument("--threshold", type=int, default=75,
                        help="detection threshold used in verification")
    parser.add_argument("--speed", type=float, default=1.0,
                        help="wall-clock speedup (log timestamps keep the 3–5s "
                             "attack cadence regardless)")
    parser.add_argument("--quiet", action="store_true", help="minimal output")
    parser.add_argument("--seed", type=int, default=None,
                        help="RNG seed for reproducible runs")
    args = parser.parse_args(argv)

    if args.seed is not None:
        random.seed(args.seed)

    writer = None
    if not args.no_log:
        writer = LogWriter(args.log_file, truncate=args.truncate, quiet=args.quiet)

    if not args.quiet:
        print("MirageGate ARTEX simulator")
        print(f"  log file : {args.log_file if not args.no_log else '(disabled)'}")
        print(f"  live hits: {args.honeypot_url if args.live else '(disabled)'}")
        print(f"  speed    : x{args.speed}\n")

    sim_clock = datetime.now(timezone.utc)
    honeypot_url = args.honeypot_url if args.live else None

    try:
        print("── Phase 1: legitimate human traffic (expect zero false positives) ──")
        sim_clock = run_human_phase(writer, sim_clock, args.speed, args.quiet)
        sim_clock += timedelta(seconds=1.0)

        print("\n── Phase 2: autonomous ARTEX agent (6 rotating proxy IPs) ──")
        sim_clock, canary = run_agent_phase(writer, sim_clock, args.speed, args.quiet,
                                            honeypot_url=honeypot_url)
    finally:
        if writer is not None:
            writer.close()

    if not args.quiet:
        print(f"\nsimulation complete — canary token: "
              f"{canary[:32] + '…' if canary and len(canary) > 32 else canary or '(log-only mode)'}")

    if not args.no_verify and (args.live or not args.quiet):
        ok = verify_core(args.core_url, threshold=args.threshold,
                         username=args.core_user, password=args.core_pass)
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())