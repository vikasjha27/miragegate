# Changelog

All notable releases of MirageGate. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

## [1.4.0] — 2026-12-22

Cloud-native integration & threat-intelligence sharing upgrade.

### Added

- **Sub-millisecond ForwardAuth endpoint** — `ANY /api/v1/forward-auth`
  (`X-Mirage-Secret` authenticated) for Traefik ForwardAuth, Nginx `auth_request`
  and Envoy ext_authz. Reads `X-Forwarded-For` / `X-Real-IP` and the optional
  `X-MirageGate-Actor` mesh header against the reactor's in-memory enforcement
  snapshot (zero SQLite on the hot path, primed at startup, rebuilt on every
  map regeneration): `403` + `X-MirageGate-Action: block` for blocked actors,
  `200` (or configurable `418` via `FORWARD_AUTH_HONEYPOT_STATUS`) +
  `X-MirageGate-Action: honeypot` + `X-MirageGate-Actor: <actor_id>` for
  honeypot divert, `200` + `allow` otherwise — verdicts apply on the very next
  proxy request, **no file reloads**.
- **Live STIX 2.1 threat feed** — `GET /api/v1/feeds/stix` (Bearer API key)
  returns one aggregated STIX 2.1 bundle of all canary-confirmed autonomous-AI
  actors, their rotating-proxy IPs and triggered canary indicators from the
  last 24 hours, so MISP / OpenCTI / Microsoft Sentinel can poll continuously.
  Cyber Observable Objects are deduplicated across actors and carry
  deterministic uuidv5 ids (STIX 2.1 spec requirement for SCOs) — repeated
  polls yield stable, correlatable identifiers. `Cache-Control: no-store`.
- **Production Kubernetes Helm chart** — `deploy/helm/miragegate`: core engine +
  isolated honeypot as two hardened Deployments/Services with
  `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `capabilities.drop:
  ["ALL"]` and seccomp RuntimeDefault; ConfigMap/Secret split with checksum
  rollouts; one PVC with `subPath` mounts for `/data` + `/exports`; default-deny
  NetworkPolicy isolating the honeypot (core-only ingress/egress + DNS);
  least-privilege honeypot env (six keys — never sees admin/webhook/Cloudflare
  secrets). `helm lint` clean.
- Docs: ForwardAuth + STIX feed + Helm deployment wiring in
  `docs/INTEGRATIONS.md`; API rows and enforcement notes in
  `docs/ARCHITECTURE.md`; feature matrix + API surface in `README.md`;
  `FORWARD_AUTH_HONEYPOT_STATUS` in `.env.example` and both compose files.

### Tests

- ForwardAuth: secret enforcement, allow/block/honeypot verdicts + headers,
  418 divert config, XFF/X-Real-IP extraction, ANY-verb support, reactor
  snapshot sync across detections / manual overrides / policy flips.
- STIX feed: aggregation, 24 h + confirmed-only filtering, Bearer auth,
  dedup, cross-poll id stability, canary-confirmed marking.

## [1.3.0] — 2026-12-22

Authorized red-team alert suppression + anti-ARTEX evasion hardening.

### Added

- **Authorized Red-Team Alert Suppression** — time-bound or scoped suppression
  windows persisted in SQLite (`suppression_rules`): `label`, `enabled` toggle,
  optional `expires_at` (UTC, automatic expiration), `cidr_list` (comma-separated
  IPs/CIDRs) and `header_secret` matching an optional `X-Mirage-RedTeam` request
  header (follows drill traffic through rotating-proxy egress). Two modes:
  - **`mute_alerts`** — full correlation, scoring and forensic-bundle recording
    continue; matching actors/events are marked `suppressed = true` with the
    active label, while external SIEM forwarding and Slack/Teams/Webhook
    notifications (plus signed detection webhooks and Cloudflare edge pushes)
    stay muted. Session latch: once suppressed, the badge stays for the
    session's lifetime.
  - **`bypass_all`** — correlation and enforcement skipped entirely (like the
    allowlist, but time-bound), with a `SuppressionBypasses()` counter.
  - Scope is mandatory — an unscoped rule matches nothing, so a misconfigured
    rule can never mute the whole program. Header-secret comparison is
    constant-time; secrets are only ever disclosed masked.
- **Settings & dashboard UI** — Red-Team Suppression card under Settings →
  Security & Maintenance: live active-status banner, quick-mute presets
  (1 h / 4 h / 24 h) and custom UTC window, CIDR + header-secret inputs, rule
  list with per-rule toggle/delete, and one-click **End Suppression Now**
  (disables all enabled rules — audit trail preserved). Matching actors wear a
  🔇 **SUPPRESSED** badge on the Threat Radar, actor detail header and forensic
  timeline, so analysts instantly know why no alert fired.
- **Anti-ARTEX evasion hardening:**
  - **Polymorphic realistic canaries** (honeypot) — decoy tokens in `/.env`,
    `/.git/config` and `/wp-config.php` are now high-entropy, realistic
    production secrets (AKIA-shaped AWS keys, 32-hex trace ids, strong DB
    passwords, structurally valid HS256 JWTs) with **zero static prefixes**
    (`canary-`, `mirage-`, …) and no marker strings in any response body or
    header — automated `decoy_detect` scanners cannot fingerprint the surface.
    A full response sweep regression test enforces the policy.
  - **Stealth browser & redirector anomaly scoring** — new +15
    `stealth_mismatch` behavioral factor (operator-tunable via
    `weight_stealth`): awarded when a modern Chrome/Firefox user agent
    (major ≥ 90) lacks the standard browser headers those engines always send
    (`Sec-Fetch-Mode` / `Accept-Language`), or when a request carries an
    `X-Redirector-Target` redirector relay header — catching headless
    masquerade and redirector-chain evasion used by ARTEX-style tooling.

### Changed

- Detection fanout moved into a dedicated `internal/pipeline` package
  (`Fanout.Handle`): the reactor always runs, but suppressed detections return
  early before SIEM `Emit` / notifier `Notify` — one testable path, no drift.
- `actors` / `events` gain `suppressed` + `suppression_label` columns via
  guarded migrations; forensic bundles carry suppression provenance.
- Version strings bumped to 1.3.0 (CEF product version, forwarder/notifier
  user agents, honeypot `APP_VERSION`).

### Tests

- Suppression: active vs. expired vs. disabled windows, `mute_alerts` records
  evidence but mutes forwarder/notifier/webhook/Cloudflare, `bypass_all` skips
  everything, header-secret matching (right/wrong/rotating IPs), session latch,
  canary-confirmation suppression, store CRUD + NULL-expiry round-trips, API
  validation/masking/lifecycle endpoints.
- Stealth: unit matrix (modern vs. legacy UA, missing header combinations,
  redirector header), configurable weight, tuning validation.
- Honeypot: realistic canary formatting with zero static prefixes; sweep test
  asserting no `canary|mirage|decoy|honeypot` marker in any response body/header.
- Simulator harvests realistic secrets (AKIA key → DB password) — no prefixed
  fallbacks.

## [1.0.1] — 2026-12-21

### Fixed

- Unified navbar partial across all pages (single embedded source of truth).
- Actor enforcement map is regenerated on every settings save, not just on
  detections.

## [1.0.0] — 2026-12-21

Initial release: passive Nginx/Caddy/Envoy/Traefik JSON log ingestion,
cross-IP ActorKey fingerprinting, autonomous 0–100 behavioral scorer,
SHA-256 sealed forensic evidence bundles, high-interaction honeypot with
per-session canaries, reactor enforcement (observe/block/honeypot) with
Nginx/Caddy actor maps, embedded HTMX+Tailwind SOC dashboard, SQLite WAL
cold tier, built-in auth, STIX 2.1 export, and the synthetic ARTEX simulator.

[Unreleased]: https://github.com/vikasjha27/miragegate/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/vikasjha27/miragegate/releases/tag/v1.4.0
[1.3.0]: https://github.com/vikasjha27/miragegate/releases/tag/v1.3.0
[1.0.1]: https://github.com/vikasjha27/miragegate/releases/tag/v1.0.1
[1.0.0]: https://github.com/vikasjha27/miragegate/releases/tag/v1.0.0