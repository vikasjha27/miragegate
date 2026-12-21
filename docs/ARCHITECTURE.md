# MirageGate — Architecture

MirageGate is an open-source, defensive *attack-surface mirage*: it passively ingests
reverse-proxy access logs, correlates rotating-proxy attackers into single actors via a
cross-IP fingerprint, scores their behaviour with an autonomous AI behavioral scorer, and
responds with pluggable actions (observe / block / honeypot) while preserving a forensically
sound evidence trail.

---

## 1. Two-Container Architecture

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
                     │  Go 1.23+, chi, :8080 │
                     │  ┌─────────────────┐  │
                     │  │ ingestor        │  │   passive, non-blocking
                     │  │ (file tailer)   │  │
                     │  ├─────────────────┤  │
                     │  │ correlator      │  │   ActorKey linking +
                     │  │ (scorer+bundle) │  │   0–100 behavioral score
                     │  ├─────────────────┤  │
                     │  │ reactor         │  │   observe|block|honeypot
                     │  └─────────────────┘  │
                     │  store: hot TTL cache │
                     │         + SQLite WAL  │
                     └───────┬───────┬───────┘
                             │       │ signed canary callback (HMAC/token)
                             │       ▼
                     ┌───────────────────────┐
                     │  miragegate-honeypot  │
                     │  Python 3.12+FastAPI  │
                     │  decoy LLM/API on :8089│
                     └───────────────────────┘
```

| Container             | Runtime                        | Port  | Role                                                                 |
|-----------------------|--------------------------------|-------|----------------------------------------------------------------------|
| `miragegate-core`     | Go 1.23+, chi, modernc sqlite  | 8080  | Ingestion, correlation, scoring, reactor, evidence locker, dashboard |
| `miragegate-honeypot` | Python 3.12, FastAPI, uvicorn  | 8089  | Isolated decoy surface (fake LLM endpoints, fake `.env`/admin paths) |

The honeypot is **isolated by design**: it shares no code, no process, and no storage with the
core. Its only outbound interaction is reporting canary hits to the core over the internal
Docker network, authenticated with the shared `CANARY_TOKEN`.

## 2. Cross-IP Actor Fingerprinting (ActorKey)

Attackers rotating across proxy IPs defeat IP-based rate limiting. MirageGate therefore keys
actors by a *client-stack fingerprint* that survives IP rotation:

```
ActorKey = SHA256(
      TLS_Hint                      -- TLS/JA3-style hint, "plain" when unobservable
    + Normalized_Header_Order       -- lowercased header names in wire-appearance
                                      order (sorted fallback when order is unobservable)
    + UserAgent_Family              -- coarse family: chrome|firefox|safari|edge|curl|
                                      python-requests|go-http-client|scanner|...
    + Endpoint_Cluster              -- campaign-level target surface (see below)
)
```

`Endpoint_Cluster` is deliberately **campaign-level**: the whole dynamic application
surface collapses into one cluster (`dynamic`), so an attacker's recon probes
(`/.env`, `/swagger.json`), schema harvesting (`/.git/config`, `/actuator`) and inference
attacks (`/v1/chat/completions`) unify into a single actor when the client stack matches.
Only clearly separable surfaces — static assets (`/static/…`, `/favicon.ico`, …) — get
their own cluster, keeping CDN noise out of actor identity. Route-level granularity
(ID-normalized patterns like `/v1/users/:id`) is used *inside* the scorer for
adaptive-payload-mutation grouping ("same route/parameter"), not for identity.

All events sharing an ActorKey collapse into a single **ActorSession**, regardless of source IP.
IPs are then used as a *velocity signal* (proxy-hopping detection), never as identity.

## 3. Autonomous AI Behavioral Scorer (0–100)

Each session accumulates score from independent behavioral factors (awarded once per session):

| Factor                        | Points | Trigger |
|-------------------------------|-------:|---------|
| LLM Inference Cadence         |    +25 | Probe → 2s–15s pause → mutated-payload loop against LLM-style routes (`/v1/chat/completions`, `/api/generate`, `/infer`, …) |
| Adaptive Payload Mutation     |    +30 | Escalating exploit classes (SQLi → SSTI → SSRF → path traversal, ≥2 distinct classes or ≥3 mutated values) on the same route/parameter |
| Proxy Hopping Velocity        |    +20 | ≥3 distinct IPs (or ASNs) sharing one ActorKey or token within a 5-minute window |
| Recon & Schema Harvesting     |    +15 | Probing `/.env`, `/swagger.json`, `/openapi.json`, `/graphql`, `/.git/config`, `/actuator`, … |
| Instant Confirmation          |   +100 | Canary credential/callback hit reported by the honeypot (clamps score to 100) |

Score is clamped to **0–100**. When a session crosses the detection threshold
(**default 75**, configurable via `DETECTION_THRESHOLD`), the forensic pipeline fires.

Example: recon (15) + cadence (25) + mutation (30) + proxy hopping (20) = **90 → detected**.

## 4. Forensic Evidence Locker

On threshold crossing the correlator:

1. Assembles an **evidence bundle**: actor key, score, awarded factors with timestamps, all
   observed IPs, the full recent event set, and raw log lines (WARC-style capture).
2. Computes **SHA-256** over the canonical bundle JSON (integrity hash, stored inside the
   bundle and in SQLite).
3. Writes the bundle to `EXPORT_DIR` as `mg_bundle_<actor12>_<unixnano>.json` (mode `0600`).
4. Persists it in the cold store (`evidence_bundles` table / Redis).

Bundles are immutable and hash-chained by construction: any post-hoc edit invalidates the
recorded SHA-256.

## 5. Storage Tiers

- **Hot tier** — in-memory TTL sliding-window cache (correlator sessions, per-actor IP maps
  with 5-minute velocity pruning). Optional Redis adapter (`STORE_DRIVER=redis`, `REDIS_URL`)
  for multi-replica deployments.
- **Cold tier** — SQLite via `modernc.org/sqlite` (pure Go, zero CGO), opened with
  `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`. Tables: `actors`, `events`,
  `evidence_bundles`, `settings`.

## 6. Reactor & Enforcement

Pluggable action engine with three modes:

- `observe` — record + evidence only (default; safe to run in production).
- `block`  — marks the actor blocked and regenerates `EXPORT_DIR/miragegate_actors.map`.
- `honeypot` — marks the actor honeypotted; traffic can be repointed at `:8089`.

The regenerated map contains two Nginx `map` blocks: an **IP-keyed enforcement map**
(`map $remote_addr $mg_action`) for edge/proxy enforcement, and an **ActorKey map**
(`map $http_x_miragegate_actor $mg_actor_action`) for service-mesh propagation.
Copy-paste wiring for Nginx, Caddy, Traefik and Cloudflare:
[docs/INTEGRATIONS.md](INTEGRATIONS.md).

On every confirmed detection the reactor also dispatches a **signed JSON webhook**
(`X-MirageGate-Signature: sha256=<HMAC-SHA256(secret, ts + "." + body)>`).

## 7. Ingestion Pipeline

`ingestor.Tailer` watches configured paths for JSON access logs (Nginx, Caddy, Envoy,
Traefik — auto-detected by JSON shape). It is **passive and non-blocking**:

- Reads by byte offset; detects **rotation** (inode change via `os.SameFile`) and
  **truncation** (size regression) and re-syncs cleanly.
- Emits into a buffered channel; under backpressure it **drops with a counter** instead of
  stalling the producer or the consumer.
- Normalizes every line into a `model.RequestEvent`.

## 8. HTTP API (v1)

`internal/api` exposes the v1 REST + HTMX surface. Content negotiation:
HTMX/browser requests get HTML fragments; `?format=json` (or
`Accept: application/json`) gets JSON.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Embedded SOC dashboard (KPIs poll `every 2s`, radar polls `every 5s`) |
| `/api/v1/stats` | GET | KPI cards: active actors, proxy clusters caught, honeypot traps, canary alerts |
| `/api/v1/actors` | GET | Threat Radar; filters: `q`, `status`, `min_score` |
| `/api/v1/actors/{id}` | GET | Forensic detail: Probe → Pause → Pivot timeline, Δ latency, mutation diffs, bundle + STIX links |
| `/api/v1/actors/{id}/action` | POST | Manual override: `block` \| `honeypot` \| `clear` (persists + regenerates actor map) |
| `/api/v1/actors/{id}/bundle` | GET | Download the SHA-256 sealed JSON evidence bundle |
| `/settings`, `/api/v1/settings` | GET/POST | Live config panel persisted to SQLite (mode, threshold, webhook URL/secret; secret only ever disclosed masked). Saving ACTION_MODE or DETECTION_THRESHOLD immediately re-evaluates all stored actors (`Engine.ApplyPolicy`) and regenerates the actor map — UI toggles take effect without new traffic. Every page shares one embedded navbar partial (`internal/web/assets/navbar.html`) |
| `/api/v1/honeypot-events` | POST | Honeypot telemetry + canary triggers, authenticated via `X-Mirage-Secret` |
| `/api/v1/export/stix/{actor_id}` | GET | STIX 2.1 bundle (indicator + ipv4-addr + user-agent + observed-data) |

Settings written through the panel are re-applied on engine start
(`restoreSettings` in `cmd/server`), so operator changes survive restarts.

## 9. Repository Layout

```
miragegate/
├── AGENTS.md                  # mandatory engineering rules (source of truth)
├── docs/ARCHITECTURE.md       # this document
├── docker-compose.yml         # production (2 containers)
├── docker-compose.dev.yml     # macOS dev overlay (dev_sandbox mounts)
├── .env.example               # every configuration variable
├── core-engine/               # Go 1.23+ core (chi, modernc sqlite, zero CGO)
│   ├── cmd/server/main.go     # wiring, graceful shutdown, -healthcheck
│   └── internal/
│       ├── model/             # shared types (RequestEvent, Actor, EvidenceBundle, …)
│       ├── store/             # StateStore: hot TTL cache + SQLite WAL (+ Redis adapter)
│       ├── ingestor/          # non-blocking tailer + Nginx/Caddy/Envoy/Traefik parsers
│       ├── correlator/        # ActorKey linking, 0–100 scorer, forensic bundle exporter
│       ├── reactor/           # observe|block|honeypot, actor map, signed webhooks
│       ├── stix/              # STIX 2.1 IOC bundle builder
│       ├── api/               # chi routes, v1 REST + HTMX API, forensic timeline UI
│       └── web/               //go:embed HTMX + Tailwind dashboard + settings panel
├── honeypot/                  # Python 3.12 + FastAPI decoy (:8089)
└── dev_sandbox/               # local logs/data/exports for dev overlay
```