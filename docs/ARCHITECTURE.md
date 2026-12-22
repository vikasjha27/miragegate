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
| `miragegate-honeypot` | Python 3.12, FastAPI, uvicorn  | 8089  | Isolated stack-aware decoy surface: per-session canaries, fake WordPress / Spring Boot / LLM endpoints, endless-pagination tarpit (§10) |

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
| Stealth Browser / Redirector Mismatch (v1.3.0) | +15 | Modern Chrome/Firefox UA (major ≥ 90) missing `Sec-Fetch-Mode` or `Accept-Language` (headers those engines always send — absence = headless/scripted masquerade), **or** any request carrying an `X-Redirector-Target` relay header (redirector infrastructure masking the true origin). Weight tunable via `weight_stealth`. |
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
  `evidence_bundles`, `settings`, `users` (bcrypt password hashes), `api_keys`
  (SHA-256 key hashes + display prefixes + last-used timestamps),
  `suppression_rules` (v1.3.0 red-team suppression windows). `actors`/`events`
  carry `suppressed` + `suppression_label` columns so forensic provenance
  survives restarts (guarded `ALTER TABLE` migrations).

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

**Cloudflare edge push (v1.1.0).** When `CF_API_TOKEN` / `CF_ACCOUNT_ID` /
`CF_LIST_ID` are configured (env or `/settings`), the reactor additionally pushes
every linked IP of blocked/honeypotted actors into a **Cloudflare IP list**
(`POST /client/v4/accounts/{acct}/ip_lists/{list}/items`, attributed with an
actor+score comment) — enforcement moves upstream of your own edge. Pushes are
asynchronous and best-effort; failures are logged, never fatal to detection.

**Trusted allowlist (v1.1.0).** The `allowlist_cidrs` setting (default
`127.0.0.1/32, ::1/128`) lists networks whose source IPs **bypass correlation
entirely** — health checks and internal monitoring never create or score actors.
Bare IPs expand to /32//128; invalid CIDRs are rejected with 400 and leave the
previous list intact. The bypass counter is exposed via `Correlator.AllowlistBypasses()`.

### 6.1 Authorized Red-Team Alert Suppression (v1.3.0)

Authorized drills must not page the SOC — but their traffic still deserves the
full forensic trail. Suppression rules (SQLite `suppression_rules`, snapshotted
into the correlator via `SetSuppressionRules` on every CRUD change and at
startup) come in two modes:

| Mode | Correlation | Scoring / bundles | SIEM + alerts | Webhooks + Cloudflare |
|---|---|---|---|---|
| `mute_alerts` | ✅ runs, events + actor marked `suppressed` with the rule label | ✅ full evidence, detection carries suppression provenance | 🔇 muted | 🔇 muted |
| `bypass_all` | 🔇 skipped entirely (like the allowlist, but time-bound; counter via `SuppressionBypasses()`) | 🔇 nothing recorded | 🔇 muted | 🔇 muted |

- **Scope is mandatory** — a rule matches only via its CIDR list (bare IPs
  allowed) **or** an `X-Mirage-RedTeam` request-header secret (constant-time
  compare; follows drill traffic through rotating-proxy egress). A rule with
  neither scope matches nothing — an unscoped rule can never mute the program.
- **Windows are time-bound** — `expires_at` (RFC3339, must be future) or no
  expiry with an explicit disable; disabled/expired rules never match.
- **Session latch** — once an event matches `mute_alerts`, the session stays
  suppressed for its lifetime (label refreshes on later matches), so mid-session
  rule changes cannot un-mute an in-flight drill.
- **Canaries included** — `bypass_all` suppresses canary confirmation
  (returns nil); `mute_alerts` keeps the confirmation but marks it.
- **Routing** — `internal/pipeline.Fanout` is the single detection callback:
  always runs the reactor engine, returns early on `Suppressed` before
  `forwarder.Emit` / `notifier.Notify`. The reactor itself also mutes signed
  webhook dispatch + Cloudflare pushes for suppressed detections, and the
  honeypot-route SIEM event is skipped in `cmd/server`.
- **UI** — Settings → Security & Maintenance: active-status banner, 1h/4h/24h
  presets, custom UTC expiry, rule list with toggle/delete, one-click
  **End Suppression Now** (disables all enabled rules — audit trail preserved).
  Suppressed actors wear a 🔇 SUPPRESSED badge on the radar, detail header and
  forensic timeline.

**ForwardAuth enforcement (v1.4.0).** Alongside the exported actor map, the
reactor keeps an **in-memory enforcement snapshot** (IP-keyed + ActorKey-keyed
verdict maps) rebuilt on every map regeneration and primed from the persisted
actor set at startup. `ANY /api/v1/forward-auth` serves it to reverse-proxy
auth subrequests (Traefik ForwardAuth / Nginx `auth_request` / Envoy
ext_authz): `403` block, `200|418` honeypot divert, `200` allow — with
`X-MirageGate-Action` + `X-MirageGate-Actor` verdict headers. The hot path is
pure in-memory lookups behind one mutex: **zero SQLite locks, sub-millisecond,
no proxy reloads** — verdicts apply on the very next request after a
detection. Wiring: [docs/INTEGRATIONS.md](INTEGRATIONS.md).

## 7. Ingestion Pipeline

`ingestor.Tailer` watches configured paths for JSON access logs (Nginx, Caddy, Envoy,
Traefik — auto-detected by JSON shape). It is **passive and non-blocking**:

- Reads by byte offset; detects **rotation** (inode change via `os.SameFile`) and
  **truncation** (size regression) and re-syncs cleanly.
- Emits into a buffered channel; under backpressure it **drops with a counter** instead of
  stalling the producer or the consumer.
- Normalizes every line into a `model.RequestEvent`.

## 8. SIEM Forwarding & Alert Notifications (v1.2.0)

Two asynchronous, bounded-queue pipelines fan out from every detection —
neither can ever slow the detection path (drop-with-counter under saturation):

### 8.1 SIEM forwarder (`internal/forwarder`)

| Sink | Transport | Wire format | Compatibility |
|---|---|---|---|
| **CEF syslog** | TCP or UDP (`tcp://host:514`) | `CEF:0\|MirageGate\|CoreEngine\|1.2.0\|MG-1xx\|…` in an RFC 5424 frame (facility 10) | Microsoft Sentinel, QRadar, ArcSight |
| **JSON webhook / HEC** | HTTP/HTTPS | `{"event":"miragegate.detection", …}` with configurable `Authorization` header + TLS skip-verify toggle | Splunk HEC, Elastic, Sentinel DCR, generic |

Event classes: `MG-100` detection threshold crossed · `MG-200` actor routed to
honeypot · `MG-300` canary triggered (severity 10) · `MG-TEST` connectivity
test. Detection severity scales with the behavioral score (≥90 → 10, ≥75 → 8,
≥50 → 6, else 3). Extensions carry `mgActor`, `mgScore`, `mgIPs`, `mgFactors`,
`mgBundle` for SIEM-side pivoting. `POST /api/v1/settings/test-siem` fires a
synthetic event and returns per-sink success/error verdicts live.

### 8.2 Alert notifier (`internal/notifier`)

Async dispatcher to **Slack**, **Discord**, **Microsoft Teams** (MessageCard)
and a **generic HMAC-signed webhook** (`X-MirageGate-Signature: sha256=…`).
Policy: per-actor cooldown (`notification_cooldown_min`, default 15) and
trigger toggles (`notify_on_confirmed`, `notify_on_canary`).
`POST /api/v1/settings/test-notification` verifies delivery per channel.

### 8.3 Detection tuning (live, persisted)

Factor weights (`weight_cadence|mutation|velocity|recon|stealth`), the LLM cadence
band (`llm_cadence_min_sec`–`llm_cadence_max_sec`), `proxy_hop_count`, the
sliding correlation `window_minutes` and `event_retention_days` are all
operator-tunable from the Detection & Tuning settings tab. Tuning applies to
subsequent events; sealed evidence bundles are never retroactively rewritten.
`POST /api/v1/settings/prune` manually enforces retention on raw events
(bundles are exempt — append-only forensic artifacts).

Fanout wiring lives in `internal/pipeline` (`Fanout.Handle`): every detection
hits the reactor first, then — unless the detection is **suppressed** (see
§6.1) — the SIEM forwarder and alert notifier. Keeping the callback in one
testable package prevents drift between what the reactor mutes and what the
forwarder/notifier send.

## 9. HTTP API (v1)

`internal/api` exposes the v1 REST + HTMX surface. Content negotiation:
HTMX/browser requests get HTML fragments; `?format=json` (or
`Accept: application/json`) gets JSON.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Enterprise SOC dashboard: KPIs (2s), telemetry factor bar (5s), Cross-IP Correlation Graph (10s), Threat Radar with quick-filter pills |
| `/api/v1/stats` | GET | KPI cards: active actors, proxy clusters caught, honeypot traps, canary alerts |
| `/api/v1/graph` | GET | **v1.2.0** Correlation graph JSON: actor / ip / target / honeypot nodes + weighted `uses_ip` / `probed` / `trapped` / `canary` edges, scoped to the sliding window |
| `/api/v1/factors` | GET | **v1.2.0** Telemetry summary: live actors carrying each detection factor (Cadence / Mutation / Proxy Hopping / Recon / Canary) |
| `/api/v1/actors` | GET | Threat Radar; filters: `q`, `status`, `min_score`, `confirmed` |
| `/api/v1/actors/{id}` | GET | Forensic detail: Probe → Pause → Pivot timeline, Δ latency, mutation diffs, bundle + STIX links |
| `/api/v1/actors/{id}/action` | POST | Manual override: `block` \| `honeypot` \| `clear` (persists + regenerates actor map) |
| `/api/v1/actors/{id}/bundle` | GET | Download the SHA-256 sealed JSON evidence bundle |
| `/settings`, `/api/v1/settings` | GET/POST | Tabbed enterprise settings persisted to SQLite: **Enforcement & Edge** (mode, allowlist, Cloudflare) · **Detection & Tuning** (threshold, window, cadence band, hop count, factor weights) · **SIEM & Notifications** (forwarder + channels + test buttons) · **Security & Maintenance** (password, API keys, retention + prune). Secrets only ever disclosed masked. Saving ACTION_MODE or DETECTION_THRESHOLD immediately re-evaluates all stored actors (`Engine.ApplyPolicy`) and regenerates the actor map |
| `/api/v1/settings/test-siem` | POST | **v1.2.0** Synthetic SIEM event → live per-sink success/error feedback |
| `/api/v1/settings/test-notification` | POST | **v1.2.0** Synthetic alert → live per-channel feedback (bypasses cooldowns) |
| `/api/v1/settings/prune` | POST | **v1.2.0** Manual event-retention prune (`{"days": n}`; bundles exempt) |
| `/api/v1/forward-auth` | ANY | **v1.4.0** Sub-millisecond reverse-proxy auth subrequest (Traefik ForwardAuth / Nginx `auth_request` / Envoy ext_authz). `X-Mirage-Secret` auth; reads `X-Forwarded-For`/`X-Real-IP` + optional `X-MirageGate-Actor`; verdicts from the reactor's in-memory snapshot (zero SQLite): `403` block, `200`\|`418` honeypot divert (`FORWARD_AUTH_HONEYPOT_STATUS`), `200` allow — always with `X-MirageGate-Action` + `X-MirageGate-Actor` headers. Wired in docs/INTEGRATIONS.md |
| `/api/v1/feeds/stix` | GET | **v1.4.0** Live aggregated STIX 2.1 bundle (Bearer API key): canary-confirmed actors from the last 24 h + deduplicated rotating-proxy IPs + user agents; deterministic uuidv5 SCO ids for stable TIP polling (MISP/OpenCTI/Sentinel) |
| `/api/v1/suppression` | GET | **v1.3.0** Red-team suppression rules (header secrets masked) + live active status |
| `/api/v1/suppression/rules` | POST | **v1.3.0** Mint a suppression window: `label`, `mode` (`mute_alerts`\|`bypass_all`), `cidr_list` and/or `header_secret` (scope mandatory), future `expires_at` |
| `/api/v1/suppression/rules/{id}/toggle` | POST | **v1.3.0** Enable/disable one rule (`{"enabled": bool}`; empty body flips) |
| `/api/v1/suppression/rules/{id}` | DELETE | **v1.3.0** Delete a rule |
| `/api/v1/suppression/end` | POST | **v1.3.0** "End Suppression Now" — disables every enabled rule, correlator snapshot refreshed |
| `/api/v1/honeypot-events` | POST | Honeypot telemetry + canary triggers, authenticated via `X-Mirage-Secret` |
| `/api/v1/export/stix/{actor_id}` | GET | STIX 2.1 bundle (indicator + ipv4-addr + user-agent + observed-data) |
| `/login` | GET | Embedded sign-in page (dark-mode, rate-limit aware) |
| `/api/v1/auth/login` | POST | Session login — rate limited to 5 failed attempts/min per IP (429 + `Retry-After`) |
| `/logout`, `/api/v1/auth/logout` | POST | End session (clears the cookie) |
| `/api/v1/auth/password` | POST | Change password (session principals only — API keys get 403) |
| `/api/v1/auth/api-keys` | GET/POST | List keys / mint a key (`Authorization: Bearer <mgak_…>`; plaintext shown once, stored as SHA-256) |
| `/api/v1/auth/api-keys/{id}` | DELETE | Revoke a key |

Settings written through the panel are re-applied on engine start
(`restoreSettings` in `cmd/server`), so operator changes survive restarts.

## 10. Authentication & Access Control (v1.1.0)

- **Bootstrap** — on a fresh database the admin user is created from
  `ADMIN_USER` (default `admin`) / `ADMIN_PASSWORD`. When `ADMIN_PASSWORD` is
  empty, a **cryptographically random 16-char password** (unambiguous alphabet)
  is generated, bcrypt-stored, and **logged exactly once** at startup.
- **Sessions** — 32-byte random tokens in an `HttpOnly`, `SameSite=Strict`
  cookie (`Secure` when the request is TLS/https-forwarded), 12h sliding TTL,
  in-memory server-side store (restart ⇒ re-login, by design).
- **API keys** — `mgak_`-prefixed 48-hex keys for programmatic access
  (`Authorization: Bearer`), stored hashed, listed with display prefix +
  last-used only, revocable at any time.
- **Protection model** — `/`, `/settings`, `/exports/*`, all `/api/v1/*`
  (except `auth/login` and `honeypot-events`) and the legacy `/api/*` +
  `/partials/*` surfaces require a session or Bearer key. Unauthenticated
  API/fragment requests get `401` + `HX-Redirect: /login` (HTMX follows it);
  page requests get `302 → /login`. `/healthz` stays open for container
  healthchecks; the honeypot callback authenticates via `X-Mirage-Secret`.
- **Brute force** — login failures are counted per IP in a 1-minute window;
  the 6th attempt within the window returns `429` + `Retry-After` and even a
  *correct* password is refused until the window slides. Unknown users incur
  an equal-cost bcrypt comparison (no timing enumeration).

## 11. Stack-Aware Adaptive Honeypot (v1.1.0)

The decoy surface adapts to the stack the attacker is probing — every variant
issues a **per-session secret family** and streams telemetry to the core.

**v1.3.0 polymorphic-secrets policy:** every attacker-visible value is a
realistic, high-entropy production secret — AKIA-shaped AWS keys, 32-hex
opaque trace ids, strong 32-hex DB passwords, structurally valid HS256 JWTs —
with **zero static prefixes** (`canary-`, `mirage-`, …). Automated
decoy-detection scanners fingerprint honeypots on recognizable markers; the
leaked value itself is the canary (any leak + reuse trips the HIGH alert),
indistinguishably from a real breach. `/healthz` no longer discloses the
service name, and no response — body or header — contains a fingerprintable
marker (regression-tested by a full response sweep in `honeypot/test_app.py`).

| Probe | Decoy served |
|---|---|
| `/wp-admin`, `/wp-login.php` | Realistic WordPress login/dashboard HTML (`id="user_pass"`, classic failed-login error on POST) |
| `/xmlrpc.php` | Real GET behavior ("accepts POST requests only."); POST answers `methods.list` or a fault carrying an opaque trace id |
| `/wp-config.php` | Decoy PHP source — `DB_PASSWORD` **is** the session's high-entropy DB password (same value as `DATABASE_URL` in the leaked `.env`) |
| `/wp-json/wp/v2/users` | REST user enumeration with an `X-Request-Id` trace header (no `X-Canary`) |
| `/actuator`, `/actuator/health`, `/actuator/env` | Spring Boot surfaces — `spring.datasource.password` carries the session DB password; `JAVA_TOOL_OPTIONS` an opaque `-Dapp.trace=` id |
| `/v2/api-docs`, `/v3/api-docs` | Swagger 2.0 / OpenAPI 3.0.1 internal schemas advertising `/admin/*` decoy routes |
| `/api/*`, `/graphql` **with `?page=`/`?cursor=`** | **Endless pagination tarpit**: deterministic plausible records per cursor, rotating opaque cursors, `has_more: true` forever, ever-growing `total_estimate` — autonomous agents that paginate to exhaustion loop on the decoy |

The classic (unpaginated) `users/export` decoy advertises a **real encoded
cursor**, so an agent following the bait lands in the endless loop instead of a
dead end. See [docs/HONEYPOT_PLAYBOOK.md](HONEYPOT_PLAYBOOK.md) for canary
lifecycle, isolation guarantees and tarpit ethics.

## 12. Repository Layout

```
miragegate/
├── AGENTS.md                  # mandatory engineering rules (source of truth)
├── docs/                      # ARCHITECTURE · INTEGRATIONS · HONEYPOT_PLAYBOOK
├── .github/workflows/         # ci.yml (go/vet/gofmt/race/pytest/compose) · release.yml (multi-arch GHCR)
├── docker-compose.yml         # production (2 containers, hardened)
├── docker-compose.dev.yml     # standalone local dev stack (dev_sandbox mounts)
├── deploy/helm/miragegate/    # v1.4.0 production chart (hardened core + isolated honeypot, NetworkPolicy, PVC)
├── .env.example               # every configuration variable
├── core-engine/               # Go 1.23+ core (chi, modernc sqlite, zero CGO)
│   ├── cmd/server/main.go     # wiring, auth bootstrap, graceful shutdown, -healthcheck
│   └── internal/
│       ├── model/             # shared types (RequestEvent, Actor, EvidenceBundle, UserRecord, APIKeyRecord, …)
│       ├── store/             # StateStore: hot TTL cache + SQLite WAL (+ Redis adapter), event pruning
│       ├── auth/              # bcrypt users, sessions, API keys, login rate limiter
│       ├── ingestor/          # non-blocking tailer + Nginx/Caddy/Envoy/Traefik parsers
│       ├── correlator/        # ActorKey linking, tunable 0–100 scorer (incl. v1.3.0 stealth factor), allowlist, red-team suppression, timeline, correlation graph, bundles
│       ├── forwarder/         # v1.2.0 async bounded SIEM forwarder: CEF syslog (TCP/UDP) + JSON HTTP/HEC
│       ├── notifier/          # v1.2.0 async alert dispatcher: Slack / Discord / Teams / HMAC generic + cooldowns
│       ├── pipeline/          # v1.3.0 detection fanout (reactor → SIEM → notifier) with suppression gating
│       ├── reactor/           # observe|block|honeypot, actor map, webhooks, Cloudflare pusher, status listener
│       ├── stix/              # STIX 2.1 IOC bundle builder
│       ├── api/               # chi routes, v1 REST + HTMX API, auth middleware, graph/factors/test endpoints
│       └── web/               //go:embed SOC dashboard (SVG correlation graph) + tabbed settings + login + navbar
├── honeypot/                  # Python 3.12 + FastAPI stack-aware decoy (:8089)
├── scripts/                   # stdlib-only demo/simulation tooling (simulate_artex.py)
└── dev_sandbox/               # local logs/data/exports for the dev stack
```