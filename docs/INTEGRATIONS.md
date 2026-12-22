# Integrations — wiring MirageGate into your edge

Three independent integration planes:

1. **Ingestion (always, every proxy):** ship reverse-proxy **JSON access logs** to a
   directory mounted read-only into `miragegate-core` (`LOG_DIR`, default `/logs`).
   Ingestion is passive — the proxy never blocks on MirageGate.
2. **Enforcement (optional):** route flagged actors to `miragegate-honeypot:8089` or
   block them, using the auto-generated actor map at
   `EXPORT_DIR/miragegate_actors.map`. The map contains two `map` blocks:

   | Variable | Keyed on | Use |
   |---|---|---|
   | `$mg_action` | `$remote_addr` (source IP) | edge enforcement — block / reroute to honeypot |
   | `$mg_actor_action` | `$http_x_miragegate_actor` | service-mesh propagation (internal callers set the header) |

   Actions: `observe` (default) · `block` · `honeypot`. The map is rewritten
   atomically on every detection and manual override; reload your proxy (or rely on
   `include` + reload watchers) to pick up changes.
3. **Real-time enforcement (v1.4.0, no reloads):** the **ForwardAuth** endpoint
   (`ANY /api/v1/forward-auth`) answers every proxy auth subrequest from an
   in-memory snapshot — block/honeypot verdicts apply on the very next request
   after a detection, with zero proxy reloads. See
   [Real-time enforcement — ForwardAuth](#real-time-enforcement--forwardauth-v140).

> **Honeypot reachability.** All snippets assume `miragegate-honeypot` is reachable
> from the proxy at `http://127.0.0.1:8089` (published port) or
> `http://miragegate-honeypot:8089` (same Docker network). The honeypot honors
> `X-Forwarded-For` / `X-Real-IP` so per-IP sessions and core-side correlation line
> up — always forward the original client IP when rerouting.

---

## Real-time enforcement — ForwardAuth (v1.4.0)

`ANY /api/v1/forward-auth` is built for per-request proxy authorization:
**Traefik ForwardAuth**, **Nginx `auth_request`** and **Envoy ext_authz** all
consume the same contract:

| Verdict | HTTP status | Headers |
|---|---|---|
| allow | `200` | `X-MirageGate-Action: allow` |
| block | `403` | `X-MirageGate-Action: block` · `X-MirageGate-Actor: <actor_id>` |
| honeypot | `200` (or `418` via `FORWARD_AUTH_HONEYPOT_STATUS`) | `X-MirageGate-Action: honeypot` · `X-MirageGate-Actor: <actor_id>` |

- **Auth:** `X-Mirage-Secret: <CANARY_TOKEN>` on every subrequest (the same
  shared secret the honeypot uses — one secret to configure).
- **Client IP:** read from `X-Forwarded-For` (first token), then `X-Real-IP`.
- **Mesh propagation:** if the incoming request carries `X-MirageGate-Actor`,
  that ActorKey is checked **before** the source IP — enforcement survives
  NAT/proxy chains.
- **Hot path:** pure in-memory map lookups (IP-keyed + ActorKey-keyed snapshot
  rebuilt on every detection / manual override / policy change, primed from the
  persisted actor set at startup). **Zero SQLite locks, sub-millisecond.**
- **Honeypot divert:** point the verdict at the decoy with no file reloads —
  proxy the request to `miragegate-honeypot:8089` when
  `X-MirageGate-Action: honeypot`.

### Traefik

```yaml
# dynamic configuration
http:
  routers:
    api:
      rule: Host(`api.example.com`)
      service: app
      middlewares: [mg-add-secret, mg-forwardauth]

  middlewares:
    # Chain order matters: the headers middleware runs FIRST, and Traefik
    # copies the (mutated) request headers into the auth subrequest — that's
    # how the shared secret reaches /api/v1/forward-auth.
    mg-add-secret:
      headers:
        customRequestHeaders:
          X-Mirage-Secret: "<CANARY_TOKEN>"
    mg-forwardauth:
      forwardAuth:
        address: http://miragegate-core:8080/api/v1/forward-auth
        trustForwardHeader: true
        authResponseHeaders:
          - X-MirageGate-Action
          - X-MirageGate-Actor

  services:
    app:
      loadBalancer:
        servers:
          - url: "http://upstream_app:3000"
```

The subrequest also carries the original `X-Forwarded-For`, which the endpoint
reads as the client IP; `authResponseHeaders` propagates the verdict headers to
the upstream.

### Nginx (`auth_request`)

```nginx
server {
    listen 443 ssl;
    server_name api.example.com;

    # Per-request verdict — no reloads, no map file needed.
    location / {
        auth_request /mg-auth;
        auth_request_set $mg_action  $upstream_http_x_miragegate_action;
        auth_request_set $mg_actor   $upstream_http_x_miragegate_actor;
        add_header X-MirageGate-Action $mg_action always;
        proxy_pass http://upstream_app;
    }

    location = /mg-auth {
        internal;
        proxy_pass              http://127.0.0.1:8080/api/v1/forward-auth;
        proxy_pass_request_body off;
        proxy_set_header        Content-Length "";
        proxy_set_header        X-Mirage-Secret "<CANARY_TOKEN>";
        proxy_set_header        X-Forwarded-For $remote_addr;
        proxy_set_header        X-MirageGate-Actor $http_x_miragegate_actor;
    }

    # honeypot verdict → divert to the decoy surface (status stays 2xx so
    # auth_request passes; reroute on the action header).
    error_page 403 = @mg_denied;
    location @mg_denied { return 403; }
}
```

For the honeypot divert, map on the header (or use `FORWARD_AUTH_HONEYPOT_STATUS=418`
and `error_page 418 = @mg_honeypot; proxy_pass http://127.0.0.1:8089;`).

### Envoy (`ext_authz`)

The endpoint implements the ext_authz status contract directly: `200` → **OK**,
`403` → **Denied**. Configure the check server against
`/api/v1/forward-auth` and propagate the verdict headers with
`allowed_client_headers: ["X-MirageGate-Action", "X-MirageGate-Actor"]`.

> **Version note:** Envoy's ext_authz HTTP check service (`http_service`) is
> available in some builds and gRPC-only in others. On gRPC-only Envoy versions,
> front the endpoint with a thin gRPC↔HTTP shim (or use `ext_proc`) — the
> allow/deny statuses and header semantics above are identical either way. The
> 200ms default ext_authz timeout comfortably exceeds MirageGate's sub-millisecond
> in-memory lookup.

---

## Nginx

**1. JSON access log** (consumed by the core ingestor):

```nginx
# /etc/nginx/conf.d/miragegate_log.conf
log_format mg_json escape=json '{'
    '"remote_addr":"$remote_addr",'
    '"time_local":"$time_local",'
    '"request_method":"$request_method",'
    '"request_uri":"$request_uri",'
    '"status":$status,'
    '"body_bytes_sent":$body_bytes_sent,'
    '"http_user_agent":"$http_user_agent",'
    '"http_host":"$host",'
    '"http_referer":"$http_referer"'
'}';
```

**2. Enforcement map** — core writes this file; include it from `http { }`:

```nginx
# /etc/nginx/miragegate_actors.map  (auto-generated — do not edit)
# map $remote_addr $mg_action { default "observe"; "203.0.113.10" "block"; ... }
```

**3. Server block** — apply verdicts before the upstream:

```nginx
# /etc/nginx/conf.d/api.conf
http {
    include /etc/nginx/miragegate_actors.map;   # defines $mg_action

    server {
        listen 443 ssl;
        server_name api.example.com;
        # ... ssl_certificate / ssl_certificate_key ...

        access_log /var/log/nginx/apiAccess.log mg_json;

        # ── MirageGate enforcement ────────────────────────────────
        if ($mg_action = "block") {
            return 403;
        }
        if ($mg_action = "honeypot") {
            proxy_pass http://127.0.0.1:8089;          # miragegate-honeypot
            proxy_set_header Host              $host;
            proxy_set_header X-Real-IP         $remote_addr;
            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
            proxy_set_header X-MirageGate-Actor $mg_actor_action;
            break;
        }

        # ── normal traffic ────────────────────────────────────────
        location / {
            proxy_pass http://upstream_app;
            proxy_set_header Host              $host;
            proxy_set_header X-Real-IP         $remote_addr;
            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        }
    }
}
```

Reload on map changes: `nginx -s reload` (or wire `EXPORT_DIR` into a reload
watcher / sidecar). Mount the same log path into the core:

```yaml
# docker-compose override
services:
  miragegate-core:
    volumes:
      - /var/log/nginx:/logs:ro
      - /etc/nginx/miragegate_actors.map:/exports/miragegate_actors.map:ro  # optional: keep map beside core
```

---

## Caddy

Caddy emits JSON access logs natively and matches on `remote_ip`. Feed the IP map
into `@matchers` (a tiny sync job can translate `miragegate_actors.map` entries into
the snippet below — entries are plain IPs + actions):

**Caddyfile:**

```caddyfile
api.example.com {
    log {
        output file /var/log/caddy/apiAccess.log {
            format json          # core ingestor parses Caddy JSON natively
        }
    }

    # ── MirageGate enforcement (synced from miragegate_actors.map) ──
    @mg_blocked {
        remote_ip 203.0.113.10 203.0.113.11
    }
    @mg_honeypot {
        remote_ip 203.0.113.20
    }

    respond @mg_blocked "403 Forbidden" 403

    reverse_proxy @mg_honeypot 127.0.0.1:8089 {
        header_up X-Real-IP {remote_host}
        header_up X-Forwarded-For {remote_host}
    }

    # ── normal traffic ────────────────────────────────────────────
    reverse_proxy upstream_app:3000
}
```

Header-based propagation (mesh) uses Caddy's `map` directive against the
ActorKey map:

```caddyfile
map {http_x_miragegate_actor} $mg_actor_action {
    observe
    # "<actor-key>" block
}
```

---

## Traefik

**1. JSON access log** (static configuration):

```yaml
# traefik.yml (static)
accessLog:
  filePath: "/var/log/traefik/access.log"
  format: json
  bufferingSize: 100
  fields:
    headers:
      defaultMode: keep
      names:
        User-Agent: keep
        Referer: keep
```

Mount `/var/log/traefik` read-only into the core (`LOG_DIR`).

**2. Enforcement** — Traefik core has no dynamic IP-blocklist middleware; the
supported patterns are:

**(a) Route error verdicts to the decoy surface** (`errors` middleware): anything
your stack answers with 403 for a flagged actor is re-served by the honeypot:

```yaml
# dynamic configuration
http:
  routers:
    api:
      rule: Host(`api.example.com`)
      service: app
      middlewares: [mg-errors]

  middlewares:
    mg-errors:
      errors:
        service: miragegate-honeypot
        status: ["403-403"]
        query: "/__mg_blocked"
        retry: 1

  services:
    app:
      loadBalancer:
        servers:
          - url: "http://upstream_app:3000"
    miragegate-honeypot:
      loadBalancer:
        servers:
          - url: "http://172.17.0.1:8089"   # published honeypot port
```

**(b) IP enforcement** — run an IP-denylist plugin (e.g.
`traefik-plugin-ip-allowlist` in deny mode) fed from `miragegate_actors.map`, or
place Nginx/Cloudflare (above) in front of Traefik and enforce there.

---

## Cloudflare

**1. Ingestion** — enable Logpush (zone logs → your object storage) and mount/ship
the JSON to the core. Cloudflare field names (`ClientIP`, `RequestPath`, …) are
handled by the core's generic parser; if you normalize in a Worker first, emit the
Nginx-JSON shape for best fidelity.

**2. Enforcement — WAF custom rules** (IP lists from the actor map; Cloudflare
supports managed IP lists, or hardcode for small sets):

| Rule | Expression | Action |
|---|---|---|
| MirageGate block | `(ip.src in $mg-blocked-ips)` | **Block** |
| MirageGate challenge (softer) | `(ip.src in $mg-watch-ips and http.user_agent contains "python-requests")` | **Managed challenge** |

**3. Enforcement — Worker reroute to the honeypot** (publish the honeypot as a
hostname, e.g. `https://honeypot.example.com`, locked to your edge):

```js
// miragegate-worker.js — Cloudflare Worker in front of the origin
export default {
  async fetch(request) {
    const ip = request.headers.get("cf-connecting-ip");
    const entry = await MG_ACTIONS.get(ip); // KV: ip → "block" | "honeypot"
    // (sync job: GET https://core.example.com/exports/miragegate_actors.map
    //  → parse `map $remote_addr $mg_action` → PUT entries to KV on a cron)

    if (entry === "block") {
      return new Response("Forbidden", { status: 403 });
    }
    if (entry === "honeypot") {
      return fetch("https://honeypot.example.com" + new URL(request.url).pathname +
                   new URL(request.url).search, request);
    }
    return fetch(request); // normal origin traffic
  },
};
```

```toml
# wrangler.toml
name = "miragegate-worker"
main = "miragegate-worker.js"
kv_namespaces = [{ binding = "MG_ACTIONS", id = "<kv-id>" }]
```

---

## Live STIX 2.1 Threat Feed (v1.4.0)

`GET /api/v1/feeds/stix` (Bearer API key — mint one in Settings → API keys)
returns one **aggregated STIX 2.1 bundle** every poll:

- every **canary-confirmed** autonomous-AI actor last seen in the **last 24 h**,
- their **rotating-proxy IPs** (`ipv4-addr` SCOs, deduplicated across actors,
  **deterministic uuidv5 ids** — repeated polls yield stable, correlatable ids,
  exactly as the STIX 2.1 spec requires for SCOs, so MISP/OpenCTI/Sentinel
  ingestors update instead of duplicating),
- observed **user agents** (from the live session timeline when the actor is
  still hot),
- one **indicator + observed-data** pair per actor; canary-confirmed actors are
  marked (`canary-confirmed` in the indicator name + description).

```bash
# poll from a TIP / SIEM connector
curl -s -H "Authorization: Bearer mgak_…" \
  https://core.example.com/api/v1/feeds/stix | jq '.objects | length'
```

`Cache-Control: no-store` — pollers always get fresh IOCs. Per-actor export
(`GET /api/v1/actors/{id}/bundle` … see the API surface) remains available for
one-off investigations.

---

## Kubernetes / Helm (v1.4.0)

Production chart: **`deploy/helm/miragegate`** — core engine + isolated
honeypot, hardened by default:

```yaml
# values.yaml (minimal)
core:
  config:
    reactorMode: honeypot          # or block
secrets:
  canaryToken: "<shared-secret>"   # REQUIRED in prod: also the ForwardAuth secret
  adminPassword: "<bootstrap>"     # empty → random, logged once (kubectl logs)
persistence:
  size: 5Gi
```

```bash
helm lint ./deploy/helm/miragegate
helm install mg ./deploy/helm/miragegate \
  --set secrets.canaryToken="$(openssl rand -hex 24)" \
  --set secrets.adminPassword="$(openssl rand -base64 12)"
```

What the chart guarantees:

| Concern | Implementation |
|---|---|
| Hardened pods | `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault` (mirrors the production compose: `read_only`, `cap_drop ALL`, no-new-privileges) |
| Two workloads | `…-core` (distroless, uid 65532) + `…-honeypot` (uid 10001) as separate Deployments/Services |
| Honeypot isolation | Optional **NetworkPolicy** (default on): the decoy is reachable **only** by the core, and may only call back to the core + DNS — production traffic can never reach it |
| Least privilege | The honeypot env lists exactly six keys — it never sees the admin password, webhook secret or Cloudflare token |
| Forensic persistence | One PVC, two `subPath` mounts: `/data` (SQLite WAL) + `/exports` (append-only bundles, actor map) |
| Secret hygiene | Single Secret (canary token, admin password, webhook/CF secrets, optional Redis URL); ConfigMap carries only non-sensitive config; pod templates carry config/secret checksums → rollout on change |
| Probes | distroless-safe: core self-checks via `/server -healthcheck`; honeypot via `GET /healthz` |

Point your reverse proxy's ForwardAuth at the core Service
(`http://<release>-core:8080/api/v1/forward-auth`) — see the ForwardAuth
section above. `helm install` prints the full wiring in NOTES.

---

## Verifying the wiring

```bash
# 1. logs flowing?  (core ingests within ~250ms of a request)
curl -s localhost:8080/api/v1/stats?format=json

# 2. enforcement map current?
curl -s localhost:8080/exports/miragegate_actors.map

# 3. ForwardAuth verdicts live?  (no reloads — verdict applies next request)
curl -si -H 'X-Mirage-Secret: <CANARY_TOKEN>' -H 'X-Forwarded-For: 203.0.113.10' \
  localhost:8080/api/v1/forward-auth | head -5
# → HTTP/1.1 403 Forbidden + X-MirageGate-Action: block   (flagged actor)
# → HTTP/1.1 200 OK      + X-MirageGate-Action: allow     (clean IP)

# 4. STIX feed?
curl -s -H "Authorization: Bearer <api-key>" localhost:8080/api/v1/feeds/stix | jq -r '.objects[0].type'

# 5. end-to-end smoke: simulate a flagged actor and watch it divert
python3 scripts/simulate_artex.py --live --truncate
```