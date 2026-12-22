<div align="center">

# 🪞 MirageGate

**Catch autonomous AI red-team agents in the mirror they can't escape.**

MirageGate passively ingests reverse-proxy access logs, correlates rotating-proxy
attackers into single actors via a cross-IP fingerprint, scores their behaviour on a
0–100 AI behavioral scale, and diverts them into a high-interaction honeypot seeded
with per-session canary tokens — while sealing a SHA-256 forensic evidence trail.

[![CI](https://github.com/miragegate/miragegate/actions/workflows/ci.yml/badge.svg)](https://github.com/miragegate/miragegate/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)](./core-engine)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](./honeypot)
[![CGO](https://img.shields.io/badge/CGO-disabled-success)](./core-engine/Dockerfile)
[![STIX](https://img.shields.io/badge/STIX-2.1-blue)](./core-engine/internal/stix)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

</div>

---

## Live SOC Dashboard Preview

![MirageGate SOC Dashboard — Cross-IP Correlation Graph & Threat Radar](demo/home.png)

*Live SOC dashboard — the interactive Cross-IP Correlation Graph (zoom, pan, click-to-inspect), telemetry factor bar and the Threat Radar with quick-filter pills. Suppressed red-team drill actors wear a 🔇 SUPPRESSED badge.*

![MirageGate Forensic Timeline & Settings](demo/home1.png)

*Forensic slide-over & enterprise settings — Probe → Pause → Pivot timeline with cURL replay export, and the tabbed settings panel (enforcement, detection tuning, SIEM & notifications, red-team suppression).*

---

## Architecture

```
                        ┌──────────────────────────────────────────────┐
                        │                host / reverse proxy           │
                        │   (Nginx · Caddy · Envoy · Traefik, JSON logs)│
                        └───────┬──────────────────────────┬───────────┘
                                │ access logs (mounted/    │ production traffic
                                │  shipped, read-only)     ▼
                                │                  ┌──────────────┐
                                ▼                  │  protected   │
                     ┌───────────────────────┐     │  upstreams   │
                     │  miragegate-core      │     └──────────────┘
                     │  Go 1.23+ · chi · :8080│
                     │  ┌─────────────────┐  │
                     │  │ ingestor        │  │  passive, non-blocking tailer
                     │  ├─────────────────┤  │
                     │  │ correlator      │  │  ActorKey linking + 0–100 scorer
                     │  ├─────────────────┤  │
                     │  │ reactor         │  │  observe | block | honeypot
                     │  └─────────────────┘  │
                     │  hot TTL cache + SQLite WAL (cold forensic store)
                     └───────┬───────┬───────┘
        flagged actors ──────┘       └────── async telemetry + canary callbacks
        (edge reroute, see                 (X-Mirage-Secret authenticated)
         docs/INTEGRATIONS.md)                     │
                     ┌─────────────────────────────▼──────┐
                     │  miragegate-honeypot  · :8089      │
                     │  Python 3.12 + FastAPI · isolated  │
                     │  decoy .env / OpenAPI / internal   │
                     │  APIs / GraphQL — per-session      │
                     │  canary tokens + LLM tarpit        │
                     └────────────────────────────────────┘
```

Two containers, no shared code or storage. The honeypot only ever talks back to the
core through one authenticated callback. Full design: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Feature matrix

| Capability | | Notes |
|---|:-:|---|
| **Sub-millisecond ForwardAuth (v1.4.0)** | ✅ | `ANY /api/v1/forward-auth` for Traefik ForwardAuth / Nginx `auth_request` / Envoy ext_authz — in-memory verdicts (zero SQLite on the hot path), `403` block / `200|418` honeypot divert with `X-MirageGate-Action` + `X-MirageGate-Actor` headers, **no proxy reloads** |
| **Live STIX 2.1 threat feed (v1.4.0)** | ✅ | `GET /api/v1/feeds/stix` (Bearer API key) — aggregated bundle of confirmed AI actors, rotating-proxy IPs and canary indicators from the last 24 h; deterministic uuidv5 SCO ids so MISP/OpenCTI/Sentinel polls dedupe cleanly |
| **Production Helm chart (v1.4.0)** | ✅ | `deploy/helm/miragegate` — hardened core + isolated honeypot (readOnlyRootFilesystem, runAsNonRoot, drop ALL, default-deny NetworkPolicy), PVC-backed forensics, least-privilege honeypot env |
| **Red-team alert suppression (v1.3.0)** | ✅ | Time-bound suppression windows for authorized drills: `mute_alerts` keeps full correlation/scoring/forensics but silences SIEM + alerts (🔇 SUPPRESSED badge on the radar), `bypass_all` skips correlation entirely; scope by CIDR **or** an `X-Mirage-RedTeam` header secret (rotating-proxy teams); quick 1h/4h/24h presets, one-click **End Suppression Now** |
| **Anti-evasion stealth scoring (v1.3.0)** | ✅ | +15 `stealth_mismatch` for modern Chrome/Firefox UAs missing `Sec-Fetch-Mode`/`Accept-Language` (headless masquerade) or carrying `X-Redirector-Target` relay headers — catches ARTEX-style redirector chains |
| **Polymorphic decoy secrets (v1.3.0)** | ✅ | Honeypot canaries are now realistic, high-entropy production secrets (AKIA keys, 32-hex trace ids, strong DB passwords, valid JWTs) with zero static prefixes — decoy-detection scanners find nothing to fingerprint |
| **Enterprise SOC dashboard (v1.2.0)** | ✅ | Interactive Cross-IP Correlation Graph (vanilla JS/SVG — zoom, pan, node filtering, click-to-inspect), telemetry factor-hit bar, radar quick-filter pills (All / Confirmed / Honeypot / Blocked / Monitoring) |
| **SIEM log forwarding (v1.2.0)** | ✅ | CEF over syslog TCP/UDP (Sentinel / QRadar / ArcSight) + JSON over HTTP/HTTPS HEC (Splunk / Elastic / Sentinel DCR) with custom auth header & TLS skip-verify; bounded async queue; one-click test endpoint |
| **Alert notifications (v1.2.0)** | ✅ | Slack / Discord / Microsoft Teams / generic HMAC-signed webhooks; per-actor cooldown (default 15 min); `notify_on_confirmed` / `notify_on_canary` triggers |
| **Detection tuning (v1.2.0)** | ✅ | Live factor weights (Cadence/Mutation/Proxy Velocity/Recon/Stealth), LLM cadence band, proxy-hop threshold, sliding window — plus event retention & manual pruning (bundles are never pruned) |
| **Built-in auth (v1.1.0)** | ✅ | bcrypt users, HttpOnly/SameSite=Strict sessions, bootstrap admin (random 16-char password logged once), Bearer API keys, 5/min-per-IP login rate limit |
| **Trusted allowlist (v1.1.0)** | ✅ | `allowlist_cidrs` setting — health checks / internal IPs bypass correlation |
| **Cloudflare edge push (v1.1.0)** | ✅ | Confirmed blocked/honeypotted IPs pushed to a Cloudflare IP list alongside the local map |
| **Stack-aware adaptive honeypot (v1.1.0)** | ✅ | Fake WordPress (`/wp-admin`, `/xmlrpc.php`, `/wp-config.php`, REST users), fake Spring Boot (`/actuator/env`, `/v2|v3/api-docs`), endless `?page=`/`?cursor=` pagination tarpit — all canary-seeded |
| **Forensic cURL export (v1.1.0)** | ✅ | "⧉ cURL" on every timeline event — copy an exact AI probe for safe inspection/replay |
| Passive log ingestion | ✅ | Nginx / Caddy / Envoy / Traefik JSON access logs; rotation- & truncation-safe; drops-with-counter under backpressure |
| Cross-IP ActorKey fingerprinting | ✅ | `SHA256(TLS_Hint + Header_Order + UA_Family + Endpoint_Cluster)` — IP rotation no longer hides an attacker |
| Autonomous behavioral scorer (0–100) | ✅ | LLM cadence +25 · payload mutation +30 · proxy hopping +20 · recon +15 · stealth mismatch +15 · canary confirmation +100 |
| Forensic evidence locker | ✅ | SHA-256 sealed JSON/WARC-style bundles, append-only, downloadable from the UI |
| High-interaction honeypot | ✅ | Per-session secrets (AWS-key-shaped, JWT, DB URLs, callback URLs) in realistic high-entropy formats — no fingerprintable prefixes — decoy OpenAPI, stateful internal APIs |
| LLM tarpit / agent stalling | ✅ | Safe indirect-prompt-injection context + cooldown headers that keep autonomous agents looping on the decoy |
| STIX 2.1 IOC export | ✅ | indicator + ipv4-addr + user-agent + observed-data per actor |
| Signed detection webhooks | ✅ | HMAC-SHA256 `X-MirageGate-Signature` |
| Edge enforcement maps | ✅ | Auto-regenerated Nginx `map` (IP-keyed + ActorKey-keyed) — see [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) |
| Embedded SOC dashboard | ✅ | HTMX + Tailwind, `//go:embed`, zero Node.js build step |
| Redis store adapter | ✅ | `STORE_DRIVER=redis` for multi-replica deployments |
| Synthetic ARTEX simulator | ✅ | `scripts/simulate_artex.py` — demo the whole pipeline locally |
| Kubernetes / Helm charts | 🔜 | planned |

## 2-minute quick start

```bash
git clone https://github.com/vikasjha27/miragegate && cd miragegate

# bring up both containers with the dev sandbox mounts
docker compose -f docker-compose.dev.yml up --build -d

open http://localhost:8080        # redirects to /login
curl -s localhost:8080/healthz    # {"ok":true,...}
```

**First login:** with no `ADMIN_PASSWORD` set, a cryptographically random
16-char admin password is generated on first boot and logged **once**:

```bash
docker compose logs miragegate-core | grep "BOOTSTRAP"
# BOOTSTRAP ADMIN PASSWORD (shown ONCE — change it in /settings): XXXXXXXXXXXXXXXX
```

Sign in at `/login`, then change the password under **Settings → Change
Password** (or set `ADMIN_PASSWORD` in `.env` before first boot).

Production: `cp .env.example .env`, set `CANARY_TOKEN` + `WEBHOOK_SECRET`, then
`docker compose up -d --build`. Every knob is documented in [`.env.example`](.env.example).

**Prebuilt multi-arch images** (linux/amd64 + linux/arm64) are published to GHCR on
every `v*` tag:

```bash
docker pull ghcr.io/miragegate/miragegate/core-engine:latest
docker pull ghcr.io/miragegate/miragegate/honeypot:latest
```

## Watch a full attack get caught (local demo)

The repo ships a standalone synthetic ARTEX simulator (stdlib Python, no installs):

```bash
# with the stack from the quick start running:
python3 scripts/simulate_artex.py --live --truncate
```

What happens, live in the dashboard:

1. **Phase 1 — legitimate human traffic** from a single IP (browser fingerprint,
   fast multi-asset requests) → *zero false positives* (score stays 0).
2. **Phase 2 — autonomous AI red-team agent** rotates across **6 proxy IPs** with one
   client-stack fingerprint: probes `/openapi.json` / `/.env` / `/swagger.json`
   (+15 recon), pauses 3–5s between LLM probes then mutates the prompt (+25 cadence),
   escalates SQLi → SSTI → path-traversal payloads on the same route (+30 mutation),
   hops proxies (+20 velocity) → **crosses the threshold, forensic bundle sealed**.
3. The agent is **diverted to the honeypot**, harvests the decoy `.env`, and triggers
   the per-session **canary token** → **⚡ Instant Confirmation: score 100**, HIGH alert,
   telemetry visible in the UI.

The script finishes with a PASS/FAIL verification against the core (the API is
session-protected since v1.1.0, so verification logs in first — set
`ADMIN_PASSWORD` before first boot, or pass `--core-pass` with the generated
password from the startup logs):

```
ADMIN_PASSWORD=demo-password docker compose -f docker-compose.dev.yml up -d
python3 scripts/simulate_artex.py --live --truncate
```

```
=== VERIFICATION (core: http://localhost:8080) ===
  [PASS] ARTEX agent detected: score=100 (threshold 75), 6 proxy IPs, confirmed=True
  [PASS] Human traffic clean: 4 session(s), scores=[0, 0, 0, 0] (< 75) — zero false positives
  [PASS] Canary alerts: 1 (>= 1 required)
```

Options: `--speed 5` (compress wall-clock), `--log-file`, `--honeypot-url`,
`--core-user`/`--core-pass`, `--no-live`, `--no-verify`, `--truncate`,
`--seed`. A static sample attack log also ships at `dev_sandbox/logs/access.log`.

## How detection works (30 seconds)

| Factor | Points | Trigger |
|---|--:|---|
| LLM Inference Cadence | +25 | probe → 2–15s pause → mutated payload loop on LLM routes |
| Adaptive Payload Mutation | +30 | escalating exploit classes (SQLi/SSTI/SSRF/traversal) on one route/parameter |
| Proxy Hopping Velocity | +20 | ≥3 distinct IPs sharing one ActorKey within 5 minutes |
| Recon & Schema Harvesting | +15 | `/.env`, `/swagger.json`, `/openapi.json`, `/graphql`, `/.git/config`, `/actuator` |
| Stealth Browser / Redirector Mismatch | +15 | modern Chrome/Firefox UA (major ≥ 90) without `Sec-Fetch-Mode`/`Accept-Language`, or any `X-Redirector-Target` relay header (v1.3.0) |
| Instant Confirmation | +100 | canary credential/callback hit from the honeypot (clamps to 100) |

Threshold default **75** (live-tunable at `http://localhost:8080/settings`, as is
every factor weight including `weight_stealth`).

**Authorized red-team drills?** Settings → Security & Maintenance → 🔇 Red-Team
Suppression: create a time-bound window scoped to your drill CIDRs (or an
`X-Mirage-RedTeam` header secret for rotating proxies). Drill traffic keeps its
full forensic trail but wears a 🔇 SUPPRESSED badge, and **no** SIEM frames,
Slack/Teams/webhook alerts, signed detection webhooks or Cloudflare pushes fire.
One click on **End Suppression Now** mutes nothing further — the audit trail stays.
Details: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** ·
canary/tarpit mechanics: **[docs/HONEYPOT_PLAYBOOK.md](docs/HONEYPOT_PLAYBOOK.md)** ·
proxy wiring: **[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)** ·
engineering rules: **[AGENTS.md](AGENTS.md)**.

## API surface (v1)

`/api/v1/*` serves HTML fragments to HTMX and JSON to clients (`?format=json`).
Everything except `POST /api/v1/auth/login` and `POST /api/v1/honeypot-events`
(`X-Mirage-Secret`) requires a session cookie or `Authorization: Bearer <api_key>`.

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/auth/login` | Session login (rate limited 5/min per IP) |
| `POST /logout` · `POST /api/v1/auth/logout` | End session |
| `POST /api/v1/auth/password` | Change password (session auth) |
| `GET/POST/DELETE /api/v1/auth/api-keys` | API key management (plaintext shown once) |
| `GET /api/v1/stats` | KPI cards (2s HTMX polling) |
| `GET /api/v1/graph` | Cross-IP correlation graph: actor / proxy-IP / target / honeypot nodes + weighted edges |
| `GET /api/v1/factors` | Telemetry bar: live actors carrying each detection factor |
| `GET /api/v1/actors` | Threat Radar — filter `q`, `status`, `min_score`, `confirmed` |
| `GET /api/v1/actors/{id}` | Forensic slide-over: Probe→Pause→Pivot timeline, latency deltas, mutation diffs |
| `POST /api/v1/actors/{id}/action` | Manual override: `block` \| `honeypot` \| `clear` |
| `GET /api/v1/actors/{id}/bundle` | Download SHA-256 sealed evidence bundle |
| `GET\|POST /api/v1/settings` | Tabbed enterprise settings persisted to SQLite — saving mode/threshold instantly re-evaluates actors + regenerates the enforcement map |
| `POST /api/v1/settings/test-siem` | Live SIEM delivery test (per-sink verdicts) |
| `POST /api/v1/settings/test-notification` | Live alert delivery test (per-channel verdicts) |
| `POST /api/v1/settings/prune` | Manual event-retention prune (`{"days": n}`; bundles exempt) |
| `ANY /api/v1/forward-auth` | **v1.4.0** Reverse-proxy auth subrequest (Traefik/Nginx/Envoy), `X-Mirage-Secret` auth — `403` block · `200\|418` honeypot divert |
| `GET /api/v1/feeds/stix` | **v1.4.0** Live aggregated STIX 2.1 threat feed (Bearer API key; 24 h confirmed-actor window) |
| `GET /api/v1/suppression` | Red-team suppression rules + live active status (secrets masked) |
| `POST /api/v1/suppression/rules` | Mint a suppression window (`mute_alerts`\|`bypass_all`, CIDR list and/or header secret, future `expires_at`) |
| `POST /api/v1/suppression/rules/{id}/toggle` · `DELETE .../rules/{id}` | Enable/disable or delete a rule |
| `POST /api/v1/suppression/end` | "End Suppression Now" — disables every enabled rule |
| `POST /api/v1/honeypot-events` | Honeypot telemetry/canary ingestion (`X-Mirage-Secret`) |
| `GET /api/v1/export/stix/{actor_id}` | STIX 2.1 IOC bundle |
| `GET /exports/miragegate_actors.map` | Generated Nginx/Caddy enforcement map |

## Repository layout

```
miragegate/
├── CHANGELOG.md            # release notes (Keep a Changelog format)
├── core-engine/            # Go 1.23+ engine (chi, modernc sqlite WAL, zero CGO)
│   └── internal/           #   store · ingestor · correlator · reactor · stix · api · web
├── honeypot/               # Python 3.12 + FastAPI isolated decoy surface
├── scripts/
│   ├── simulate_artex.py   # synthetic ARTEX attack simulator (stdlib only)
│   └── test_simulate_artex.py
├── deploy/helm/miragegate/ # v1.4.0 production Helm chart (hardened core + isolated honeypot)
├── dev_sandbox/            # local logs / data / exports for the dev compose file
├── docs/                   # ARCHITECTURE · INTEGRATIONS · HONEYPOT_PLAYBOOK
├── docker-compose.yml      # production (hardened: read-only, cap_drop ALL)
└── docker-compose.dev.yml  # standalone local dev stack
```

## Development & tests

```bash
# Go core (mandatory before any PR — see AGENTS.md)
cd core-engine
CGO_ENABLED=0 go build ./... && CGO_ENABLED=0 go test ./...

# Python (honeypot + simulator)
python3 -m venv .venv && .venv/bin/pip install -r honeypot/requirements.txt
.venv/bin/python -m unittest discover -s honeypot -v
python3 -m unittest discover -s scripts -v
```

## Security model & disclaimer

MirageGate is **defensive** tooling: it detects, records, blocks, and diverts. The
honeypot serves inert decoys and stalling context to attackers who have already tripped
it — never deploy it as a production surface, never seed it with real credentials.
Use only on systems you own or are authorized to test.

The dashboard, settings, exports and v1 API are session-protected (or Bearer-key
protected); the container healthcheck (`/healthz`) and the honeypot's
`X-Mirage-Secret` callback are the only unauthenticated surfaces. Vulnerability
reports: [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Security disclosures:
[SECURITY.md](SECURITY.md). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
