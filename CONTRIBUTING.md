# Contributing to MirageGate

Thanks for your interest in improving MirageGate! This guide covers local setup,
running the test suites, and the demo workflow that exercises the whole pipeline.

> **Read [`AGENTS.md`](AGENTS.md) first.** It is the source of truth for
> engineering rules (Go 1.23+, zero CGO, chi-only, embedded HTMX/Tailwind,
> isolated Python honeypot, mandatory tests). PRs that violate it won't be merged.

## Ground rules

- **Defensive only.** MirageGate detects, records, blocks, and diverts. It must
  never grow into an active-attack or counter-hack tool (AGENTS.md §5).
- One concern per PR. Public interface changes must update `docs/ARCHITECTURE.md`
  in the same commit (AGENTS.md §6).
- Commit messages: imperative mood, scoped — `core-engine: …`, `honeypot: …`,
  `scripts: …`, `docs: …`.

## Local setup

Requirements: Docker + Docker Compose v2, Go **1.23+**, Python **3.9+** (3.12
recommended for the honeypot suite).

```bash
git clone https://github.com/miragegate/miragegate && cd miragegate
```

### Run the stack with docker-compose.dev.yml

`docker-compose.dev.yml` is fully standalone — it builds both containers and
mounts the `dev_sandbox/` workspace (logs in, evidence out):

```bash
docker compose -f docker-compose.dev.yml up --build -d
docker compose -f docker-compose.dev.yml ps        # both should be (healthy)
open http://localhost:8080                         # SOC dashboard
```

If something on your host owns port 8080, publish the core elsewhere:

```bash
CORE_PORT=18080 docker compose -f docker-compose.dev.yml up --build -d
```

Sandbox layout:

| Path | Purpose |
|---|---|
| `dev_sandbox/logs/` | drop access logs here (read-only mount → `/logs`) |
| `dev_sandbox/data/` | SQLite cold store (gitignored) |
| `dev_sandbox/exports/` | forensic bundles + `miragegate_actors.map` (gitignored) |

Tear down with `docker compose -f docker-compose.dev.yml down`.

## Run the tests

### Go core engine (mandatory before any PR)

```bash
cd core-engine
gofmt -l .                                   # must print nothing
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./... -count=1         # all packages must pass
go test -race ./... -count=1                 # CI also enforces the race detector
```

### Python (honeypot + simulator)

The honeypot suite needs FastAPI/httpx; the simulator suite is stdlib-only.

```bash
# honeypot (3.12 in CI; 3.9+ works locally)
python3 -m venv .venv
.venv/bin/pip install -r honeypot/requirements.txt pytest
.venv/bin/python -m pytest honeypot -v        # or: python -m unittest discover -s honeypot

# simulator (stdlib only — any python3)
python3 -m unittest discover -s scripts -v
# or under pytest:  .venv/bin/python -m pytest scripts -v
```

CI (`.github/workflows/ci.yml`) runs exactly the commands above plus
`docker compose config` validation for both compose files.

## Watch the full attack pipeline (recommended for UI changes)

[`scripts/simulate_artex.py`](scripts/simulate_artex.py) is a standalone
(stdlib-only) synthetic attacker. With the dev stack running:

```bash
# logs-only mode — feeds the tailer, no honeypot traffic:
python3 scripts/simulate_artex.py --truncate

# full live demo — log lines + real decoy hits + canary trigger:
python3 scripts/simulate_artex.py --live --truncate

# impatient? compress wall-clock (log timestamps keep the 3–5s cadence):
python3 scripts/simulate_artex.py --live --truncate --speed 5
```

What to expect at the end of a `--live` run (printed verification). Since v1.1.0
the API is session-protected, so verification logs in first — bring the stack
up with a known admin password (or pass `--core-pass` with the generated
password from `docker compose logs miragegate-core | grep BOOTSTRAP`):

```bash
ADMIN_PASSWORD=demo-password docker compose -f docker-compose.dev.yml up --build -d
python3 scripts/simulate_artex.py --live --truncate
```

```
=== VERIFICATION (core: http://localhost:8080) ===
  [PASS] ARTEX agent detected: score=100 (threshold 75), 6 proxy IPs, confirmed=True
  [PASS] Human traffic clean: 4 session(s), scores=[0, 0, 0, 0] (< 75) — zero false positives
  [PASS] Canary alerts: 1 (>= 1 required)
```

Useful flags: `--log-file`, `--honeypot-url`, `--core-url`, `--no-live`,
`--no-verify`, `--seed` (reproducible runs), `--quiet`.

To exercise the honeypot decoy surface directly:

```bash
curl -s localhost:8089/.env            # per-session canary family
curl -s localhost:8089/openapi.json    # schema advertising decoy routes
curl -s localhost:8089/canary/mg-canary-anything   # HIGH-alert trap
```

## Project layout & where to look

```
core-engine/
├── cmd/server/            # wiring, graceful shutdown, persisted-settings restore
└── internal/
    ├── model/             # shared types
    ├── store/             # StateStore: hot TTL cache + SQLite WAL (+ Redis adapter)
    ├── ingestor/          # non-blocking tailer + Nginx/Caddy/Envoy/Traefik parsers
    ├── correlator/        # ActorKey fingerprint, 0–100 scorer, timeline, bundles
    ├── reactor/           # observe|block|honeypot, actor map, signed webhooks
    ├── stix/              # STIX 2.1 bundle builder
    ├── api/               # chi routes, v1 REST + HTMX API
    └── web/               //go:embed dashboard + settings panel
honeypot/                 # Python 3.12 + FastAPI isolated decoy surface
scripts/                  # stdlib-only demo/simulation tooling
docs/                     # ARCHITECTURE · INTEGRATIONS · HONEYPOT_PLAYBOOK
```

## Pull request checklist

- [ ] `gofmt -l .` clean; `CGO_ENABLED=0 go build/vet/test ./...` pass
- [ ] `go test -race ./...` passes
- [ ] Python suites pass (`pytest honeypot scripts` or unittest equivalents)
- [ ] Both compose files validate (`docker compose … config --quiet`)
- [ ] New behavior has unit tests (AGENTS.md §4 — hermetic: `t.TempDir()`,
      `httptest`, no network)
- [ ] Public interface changes update `docs/ARCHITECTURE.md`
- [ ] `docker compose -f docker-compose.dev.yml up --build` still boots healthy
- [ ] Demo still works: `python3 scripts/simulate_artex.py --live --truncate`

## Releasing (maintainers)

Releases are tag-driven: pushing a `v*` tag (e.g. `v1.0.0`) triggers
`.github/workflows/release.yml`, which builds **linux/amd64 + linux/arm64**
images for `core-engine` and `honeypot` and publishes them to GHCR:

```
ghcr.io/<owner>/<repo>/core-engine:<version>
ghcr.io/<owner>/<repo>/honeypot:<version>
```

Bump nothing by hand — version tags come from git, image tags from
`docker/metadata-action`.