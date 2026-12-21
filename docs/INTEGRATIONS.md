# Integrations — wiring MirageGate into your edge

Two independent integration planes:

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

> **Honeypot reachability.** All snippets assume `miragegate-honeypot` is reachable
> from the proxy at `http://127.0.0.1:8089` (published port) or
> `http://miragegate-honeypot:8089` (same Docker network). The honeypot honors
> `X-Forwarded-For` / `X-Real-IP` so per-IP sessions and core-side correlation line
> up — always forward the original client IP when rerouting.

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

## Verifying the wiring

```bash
# 1. logs flowing?  (core ingests within ~250ms of a request)
curl -s localhost:8080/api/v1/stats?format=json

# 2. enforcement map current?
curl -s localhost:8080/exports/miragegate_actors.map

# 3. end-to-end smoke: simulate a flagged actor and watch it divert
python3 scripts/simulate_artex.py --live --truncate
```