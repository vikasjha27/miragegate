# AGENTS.md — MirageGate Engineering Rules

These rules are **MANDATORY** for every human contributor and every AI agent working in this
repository. They are the source of truth. If a change contradicts this file, the change is wrong.
When in doubt, re-read this file before writing code.

---

## 1. Language & Runtime

- Go **1.23 or newer** for the entire core engine (`./core-engine`). No exceptions, no older
  toolchains, no `go 1.21` downgrades in `go.mod`.
- **Zero CGO. Ever.** Every build must succeed with `CGO_ENABLED=0`. This is what makes the
  multi-stage distroless image possible.
- HTTP router: **`github.com/go-chi/chi/v5`** only. Do not introduce gin, echo, fiber, mux,
  gorilla, or any other router/framework.
- Database driver: **`modernc.org/sqlite`** (pure-Go SQLite). Never `mattn/go-sqlite3`.
  - Every SQLite connection **must** open with:
    ```sql
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=NORMAL;
    ```
- Python **3.12 + FastAPI** is allowed **only** inside `./honeypot` (the isolated container).
  Python must never leak into the core engine's build or runtime.
- Exception: standalone developer/demo tooling in `./scripts` (e.g. `simulate_artex.py`)
  may use the **Python standard library only** — no pip dependencies, no service
  code, nothing that runs inside a container.

## 2. Frontend

- The dashboard lives in `core-engine/internal/web/assets` and is served through
  **`//go:embed`**. The binary must remain fully self-contained.
- Stack: **HTMX + Tailwind CSS**. **No Node.js, no npm, no bundler, no build step. Ever.**
  - Tailwind is loaded via the Play CDN (or a precompiled standalone CSS committed to the repo).
  - HTMX is loaded from a pinned CDN URL.
  - Server-rendered HTML partials (`/partials/*`) are the primary rendering path; JSON under
    `/api/*` exists for programmatic clients.
- If you find yourself adding `package.json`, stop. You are violating this rule.

## 3. Architecture Boundaries

- **Two containers, no more:**
  - `miragegate-core` listens on **:8080** (Go, chi, this repo's `./core-engine`).
  - `miragegate-honeypot` listens on **:8089** (Python 3.12, FastAPI, `./honeypot`).
- Log ingestion is **passive and non-blocking**: the tailer must never block the log producer,
  never mutate the source log, and must degrade by *dropping with a counter* under backpressure —
  never by stalling.
- The honeypot container **never sees production traffic** unless the reactor explicitly routes
  an actor to it. It only ever talks back to the core via the signed canary callback.
- Cross-IP actor identity is the composite **ActorKey**:
  `SHA256(TLS_Hint + Normalized_Header_Order + UserAgent_Family + Endpoint_Cluster)`.
  Never key actors by IP alone. IP is a *velocity signal*, not an identity.
- Detection state is two-tier: **hot** sliding-window correlation state (in-memory TTL cache,
  Redis-optional) and **cold** forensic persistence (SQLite WAL / Redis). Do not collapse the
  two tiers into one.
- Every detection that crosses the threshold produces an immutable, **SHA-256 hashed forensic
  evidence bundle** written to `EXPORT_DIR`. Bundles are append-only; never rewrite them.

## 4. Testing

- **Unit tests are mandatory.** Every package in `./core-engine` ships with `*_test.go`
  coverage. A PR without tests for the code it changes is not mergeable.
- `CGO_ENABLED=0 go test ./...` must pass from a clean checkout before any merge.
- CI additionally enforces `go test -race ./...`, `go vet`, `gofmt`, the Python
  suites (`pytest honeypot scripts`), and `docker compose config` validation for
  both compose files (`.github/workflows/ci.yml`). The race detector is a
  test-time diagnostic; shipped artifacts remain CGO-free.
- The ARTEX-style rotating-proxy scenario in `internal/correlator/correlator_test.go` is the
  reference integration test — do not weaken or delete it.
- Tests must be hermetic: no network, no live Redis, no host log files. Use `t.TempDir()`,
  `httptest`, and in-memory/temp SQLite.

## 5. Security Posture

- The canary callback endpoint (`/api/internal/canary`) requires the shared
  `X-MirageGate-Canary` token; webhook deliveries are HMAC-SHA256 signed.
- Evidence bundles are written `0600`, the actor map is written atomically (tmp + rename).
- Never log full request bodies, credentials, or PII into the core's own logs. The evidence
  locker is the only place raw captures may live, and it is hash-chained.
- This project is **defensive**. It detects, records, and (optionally) blocks/repoints. It must
  never be extended into an active-attack or counter-hack tool.

## 6. Repository Hygiene

- Secrets live in `.env` (gitignored). `.env.example` documents every variable.
- Runtime artifacts (`data/`, `exports/`, `*.db`, `dev_sandbox/logs/*.log`) are gitignored.
- Commit messages: imperative mood, scoped (`core-engine: ...`, `honeypot: ...`, `docs: ...`).
- Public interface changes require updating `docs/ARCHITECTURE.md` in the same commit.