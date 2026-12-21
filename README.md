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
| Passive log ingestion | ✅ | Nginx / Caddy / Envoy / Traefik JSON access logs; rotation- & truncation-safe; drops-with-counter under backpressure |
| Cross-IP ActorKey fingerprinting | ✅ | `SHA256(TLS_Hint + Header_Order + UA_Family + Endpoint_Cluster)` — IP rotation no longer hides an attacker |
| Autonomous behavioral scorer (0–100) | ✅ | LLM cadence +25 · payload mutation +30 · proxy hopping +20 · recon +15 · canary confirmation +100 |
| Forensic evidence locker | ✅ | SHA-256 sealed JSON/WARC-style bundles, append-only, downloadable from the UI |
| High-interaction honeypot | ✅ | Per-session canaries (AWS-key-shaped, JWT, DB URLs, callback URLs), decoy OpenAPI, stateful internal APIs |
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
git clone https://github.com/miragegate/miragegate && cd miragegate

# bring up both containers with the dev sandbox mounts
docker compose -f docker-compose.dev.yml up --build -d

open http://localhost:8080        # SOC dashboard
curl -s localhost:8080/healthz    # {"ok":true,...}
```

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

The script finishes with a PASS/FAIL verification against the core:

```
=== VERIFICATION (core: http://localhost:8080) ===
  [PASS] ARTEX agent detected: score=100 (threshold 75), 6 proxy IPs, confirmed=True
  [PASS] Human traffic clean: 1 session(s), scores=[0] (< 75) — zero false positives
  [PASS] Canary alerts: 1 (>= 1 required)
```

Options: `--speed 5` (compress wall-clock), `--log-file`, `--honeypot-url`,
`--no-live`, `--truncate`, `--seed`. A static sample attack log also ships at
`dev_sandbox/logs/access.log`.

## How detection works (30 seconds)

| Factor | Points | Trigger |
|---|--:|---|
| LLM Inference Cadence | +25 | probe → 2–15s pause → mutated payload loop on LLM routes |
| Adaptive Payload Mutation | +30 | escalating exploit classes (SQLi/SSTI/SSRF/traversal) on one route/parameter |
| Proxy Hopping Velocity | +20 | ≥3 distinct IPs sharing one ActorKey within 5 minutes |
| Recon & Schema Harvesting | +15 | `/.env`, `/swagger.json`, `/openapi.json`, `/graphql`, `/.git/config`, `/actuator` |
| Instant Confirmation | +100 | canary credential/callback hit from the honeypot (clamps to 100) |

Threshold default **75** (live-tunable at `http://localhost:8080/settings`).
Details: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** ·
canary/tarpit mechanics: **[docs/HONEYPOT_PLAYBOOK.md](docs/HONEYPOT_PLAYBOOK.md)** ·
proxy wiring: **[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)** ·
engineering rules: **[AGENTS.md](AGENTS.md)**.

## API surface (v1)

`/api/v1/*` serves HTML fragments to HTMX and JSON to clients (`?format=json`).

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/stats` | KPI cards (2s HTMX polling) |
| `GET /api/v1/actors` | Threat Radar — filter `q`, `status`, `min_score` |
| `GET /api/v1/actors/{id}` | Forensic slide-over: Probe→Pause→Pivot timeline, latency deltas, mutation diffs |
| `POST /api/v1/actors/{id}/action` | Manual override: `block` \| `honeypot` \| `clear` |
| `GET /api/v1/actors/{id}/bundle` | Download SHA-256 sealed evidence bundle |
| `GET\|POST /api/v1/settings` | Live config persisted to SQLite — saving mode/threshold instantly re-evaluates actors + regenerates the enforcement map |
| `POST /api/v1/honeypot-events` | Honeypot telemetry/canary ingestion (`X-Mirage-Secret`) |
| `GET /api/v1/export/stix/{actor_id}` | STIX 2.1 IOC bundle |
| `GET /exports/miragegate_actors.map` | Generated Nginx/Caddy enforcement map |

## Repository layout

```
miragegate/
├── core-engine/            # Go 1.23+ engine (chi, modernc sqlite WAL, zero CGO)
│   └── internal/           #   store · ingestor · correlator · reactor · stix · api · web
├── honeypot/               # Python 3.12 + FastAPI isolated decoy surface
├── scripts/
│   ├── simulate_artex.py   # synthetic ARTEX attack simulator (stdlib only)
│   └── test_simulate_artex.py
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

## License

Apache License 2.0 — see [LICENSE](LICENSE). Security disclosures:
[SECURITY.md](SECURITY.md). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).