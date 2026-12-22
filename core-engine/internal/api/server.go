// Package api wires the MirageGate HTTP surface: the embedded dashboard,
// JSON API endpoints, HTMX-rendered partials, the actor map export, and the
// token-authenticated honeypot canary callback.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/miragegate/miragegate/core-engine/internal/auth"
	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/forwarder"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/notifier"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/store"
	"github.com/miragegate/miragegate/core-engine/internal/web"
)

// Server bundles the dependencies the HTTP handlers need.
type Server struct {
	Corr        *correlator.Correlator
	Store       store.StateStore
	Engine      *reactor.Engine
	Auth        *auth.Manager
	Forwarder   *forwarder.Forwarder
	Notifier    *notifier.Notifier
	ExportDir   string
	CanaryToken string
	WebFS       fs.FS

	// HoneypotAuthStatus is the HTTP status the ForwardAuth endpoint returns
	// for honeypot verdicts: 200 (default) or 418 (v1.4.0,
	// FORWARD_AUTH_HONEYPOT_STATUS). Anything else falls back to 200.
	HoneypotAuthStatus int
}

// pageData is the render context for full pages (navbar active state).
type pageData struct{ Active string }

// pageTemplates renders the static pages around the SHARED embedded navbar
// partial (single source of truth: internal/web/assets/navbar.html), so every
// page — radar, settings, anything added later — ships the exact same top
// navigation: Radar / Settings / Actor map + the live status indicator.
// Note: web.FS() is rooted at the assets directory, so patterns are bare
// file names.
var pageTemplates = template.Must(template.New("pages").ParseFS(web.FS(),
	"navbar.html", "index.html", "settings.html", "login.html"))

// renderPage executes one embedded page template with the navbar partial.
func (s *Server) renderPage(w http.ResponseWriter, name, active string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplates.ExecuteTemplate(w, name, pageData{Active: active}); err != nil {
		// Templates are parsed at init and static; an error here means the
		// response stream broke mid-write.
		_ = err
	}
}

// Routes builds the chi router.
//
// Protection model (v1.1.0):
//
//	open     /healthz (container healthcheck), /login, POST /logout,
//	         /assets/* (static shells), POST /api/v1/honeypot-events
//	         (X-Mirage-Secret authenticated)
//	protected /, /settings, /exports/*, ALL /api/v1/* (except the two above)
//	         and the legacy /api/* + /partials/* surfaces — via session
//	         cookie or Authorization: Bearer <api_key>.
func (s *Server) Routes() chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.RealIP, middleware.Recoverer)

	// ── open endpoints ──────────────────────────────────────────────────
	r.Get("/healthz", s.handleHealth)
	r.Get("/login", s.handleLogin)
	r.Post("/logout", s.handleLogout)
	r.Handle("/assets/*", http.FileServerFS(s.webSub()))

	// ── protected pages ─────────────────────────────────────────────────
	r.With(s.authMiddleware).Get("/", s.handleIndex)
	r.With(s.authMiddleware).Get("/settings", s.handleSettingsPage)
	r.With(s.authMiddleware).Get("/exports/miragegate_actors.map", s.serveMap)

	// ── v1 REST + HTMX API ──────────────────────────────────────────────
	r.Route("/api/v1", func(r chi.Router) {
		// Open: JSON login (rate limited) + honeypot telemetry callback
		// (the handler authenticates X-Mirage-Secret itself; never
		// session-authenticated so the honeypot container needs no login)
		// + the v1.4.0 reverse-proxy ForwardAuth subrequest endpoint
		// (same X-Mirage-Secret; called by Traefik/Nginx/Envoy per request).
		r.Post("/auth/login", s.v1AuthLogin)
		r.Post("/honeypot-events", s.v1HoneypotEvents)
		// r.Handle (no method prefix) matches ANY verb — ForwardAuth
		// subrequests mirror the method of the request being authenticated.
		r.Handle("/forward-auth", http.HandlerFunc(s.v1ForwardAuth))

		// Everything else requires a session or a Bearer API key.
		r.Group(func(r chi.Router) {
			r.Use(s.authMiddleware)
			r.Get("/stats", s.v1Stats)
			r.Get("/graph", s.v1Graph)
			r.Get("/factors", s.v1Factors)
			r.Get("/actors", s.v1Actors)
			r.Get("/actors/{id}", s.v1ActorDetail)
			r.Post("/actors/{id}/action", s.v1ActorAction)
			r.Get("/actors/{id}/bundle", s.v1ActorBundleDownload)
			r.Get("/settings", s.v1GetSettings)
			r.Post("/settings", s.v1PostSettings)
			r.Post("/settings/test-siem", s.v1TestSIEM)
			r.Post("/settings/test-notification", s.v1TestNotification)
			r.Post("/settings/prune", s.v1PruneEvents)
			r.Get("/export/stix/{actor_id}", s.v1ExportSTIX)
			r.Get("/feeds/stix", s.v1FeedSTIX) // v1.4.0 live TIP feed (Bearer)

			// Red-team suppression (v1.3.0).
			r.Get("/suppression", s.v1ListSuppression)
			r.Post("/suppression/rules", s.v1CreateSuppression)
			r.Post("/suppression/rules/{id}/toggle", s.v1ToggleSuppression)
			r.Delete("/suppression/rules/{id}", s.v1DeleteSuppression)
			r.Post("/suppression/end", s.v1EndSuppression)

			// Auth management.
			r.Post("/auth/logout", s.v1AuthLogout)
			r.Post("/auth/password", s.v1ChangePassword)
			r.Get("/auth/api-keys", s.v1ListAPIKeys)
			r.Post("/auth/api-keys", s.v1CreateAPIKey)
			r.Delete("/auth/api-keys/{id}", s.v1RevokeAPIKey)
		})
	})

	// ── legacy API (v0) + HTMX partials (protected: same data as v1) ────
	r.Group(func(r chi.Router) {
		r.Use(s.authMiddleware)
		r.Route("/api", func(r chi.Router) {
			r.Get("/actors", s.listActors)
			r.Get("/actors/{key}", s.getActor)
			r.Get("/events", s.listEvents)
			r.Get("/bundles", s.listBundles)
			r.Get("/bundles/{id}", s.getBundle)
			r.Get("/settings", s.getSettings)
			r.Put("/settings", s.putSettings)
			r.With(s.canaryMiddleware).Post("/internal/canary", s.canary)
		})

		r.Route("/partials", func(r chi.Router) {
			r.Get("/stats", s.partialStats)
			r.Get("/actors", s.partialActors)
			r.Get("/actors/{key}", s.partialActorDetail)
			r.Get("/bundles", s.partialBundles)
		})
	})

	return r
}

func (s *Server) webSub() fs.FS {
	if s.WebFS != nil {
		return s.WebFS
	}
	return web.FS()
}

// ── infrastructure handlers ──────────────────────────────────────────────

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "time": time.Now().UTC()})
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	s.renderPage(w, "index.html", "radar")
}

func (s *Server) serveMap(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.ExportDir, "miragegate_actors.map")
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "actor map not generated yet", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}

// canaryMiddleware guards the honeypot callback with the shared token.
func (s *Server) canaryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-MirageGate-Canary")
		if s.CanaryToken == "" ||
			subtle.ConstantTimeCompare([]byte(got), []byte(s.CanaryToken)) != 1 {
			http.Error(w, "invalid canary token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ── JSON API ─────────────────────────────────────────────────────────────

func (s *Server) listActors(w http.ResponseWriter, _ *http.Request) {
	actors := s.Corr.ListSessions()
	if len(actors) == 0 && s.Store != nil {
		if fromStore, err := s.Store.ListActors(); err == nil {
			actors = fromStore
		}
	}
	writeJSON(w, http.StatusOK, actors)
}

func (s *Server) getActor(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	a, ok := s.Corr.Session(key)
	if !ok {
		http.Error(w, "actor not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("actor")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var events []model.RequestEvent
	var err error
	if s.Store != nil {
		if key != "" {
			events, err = s.Store.RecentEvents(key, limit)
		}
	}
	if err != nil || events == nil {
		events = []model.RequestEvent{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) listBundles(w http.ResponseWriter, _ *http.Request) {
	var bundles []model.EvidenceBundle
	if s.Store != nil {
		if b, err := s.Store.ListBundles(); err == nil {
			bundles = b
		}
	}
	if bundles == nil {
		bundles = []model.EvidenceBundle{}
	}
	writeJSON(w, http.StatusOK, bundles)
}

func (s *Server) getBundle(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if s.Store == nil {
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	b, ok := s.Store.GetBundle(id)
	if !ok {
		http.Error(w, "bundle not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"detection_threshold": s.Corr.Threshold(),
		"reactor_mode":        string(s.Engine.Mode()),
	})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DetectionThreshold *int    `json:"detection_threshold"`
		ReactorMode        *string `json:"reactor_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.DetectionThreshold != nil {
		n := *body.DetectionThreshold
		if n < 0 || n > 100 {
			http.Error(w, "detection_threshold must be 0–100", http.StatusBadRequest)
			return
		}
		s.Corr.SetThreshold(n)
		if s.Store != nil {
			_ = s.Store.SetSetting("detection_threshold", strconv.Itoa(n))
		}
	}
	if body.ReactorMode != nil {
		mode := reactor.ParseMode(*body.ReactorMode)
		s.Engine.SetMode(mode)
		if s.Store != nil {
			_ = s.Store.SetSetting("reactor_mode", string(mode))
		}
	}
	s.getSettings(w, r)
}

// canaryRequest is the honeypot → core callback payload.
type canaryRequest struct {
	IP            string `json:"ip"`
	UserAgent     string `json:"user_agent"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	CredentialHit bool   `json:"credential_hit"`
	Detail        string `json:"detail"`
}

// canary handles the honeypot's signed callback. Only actual canary credential
// hits award the +100 Instant Confirmation; mere decoy probes are logged.
func (s *Server) canary(w http.ResponseWriter, r *http.Request) {
	var req canaryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if !req.CredentialHit {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok": true, "confirmed": false,
			"note": "decoy probe recorded, no canary credential hit",
		})
		return
	}
	det := s.Corr.ConfirmCanary(req.IP, req.UserAgent, req.Path, req.Detail)
	if det == nil {
		http.Error(w, "canary could not be correlated", http.StatusUnprocessableEntity)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "confirmed": true,
		"actor_key": det.ActorKey, "score": det.Score, "bundle_id": det.BundleID,
	})
}

// ── HTMX partials ────────────────────────────────────────────────────────

func (s *Server) partialStats(w http.ResponseWriter, _ *http.Request) {
	actors := s.Corr.ListSessions()
	blocked, confirmed := 0, 0
	for _, a := range actors {
		if a.Status == model.StatusBlocked {
			blocked++
		}
		if a.Confirmed {
			confirmed++
		}
	}
	bundles := 0
	if s.Store != nil {
		if b, err := s.Store.ListBundles(); err == nil {
			bundles = len(b)
		}
	}
	writePartial(w, statsTmpl, struct {
		Actors, Blocked, Confirmed, Bundles int
	}{len(actors), blocked, confirmed, bundles})
}

func (s *Server) partialActors(w http.ResponseWriter, _ *http.Request) {
	actors := s.Corr.ListSessions()
	if actors == nil {
		actors = []model.Actor{}
	}
	writePartial(w, actorsTmpl, actors)
}

func (s *Server) partialActorDetail(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	a, ok := s.Corr.Session(key)
	if !ok {
		http.Error(w, "actor not found", http.StatusNotFound)
		return
	}
	var events []model.RequestEvent
	if s.Store != nil {
		events, _ = s.Store.RecentEvents(key, 25)
	}
	writePartial(w, actorDetailTmpl, struct {
		Actor  model.Actor
		Events []model.RequestEvent
	}{a, events})
}

func (s *Server) partialBundles(w http.ResponseWriter, _ *http.Request) {
	var bundles []model.EvidenceBundle
	if s.Store != nil {
		if b, err := s.Store.ListBundles(); err == nil {
			bundles = b
		}
	}
	if bundles == nil {
		bundles = []model.EvidenceBundle{}
	}
	writePartial(w, bundlesTmpl, bundles)
}

func writePartial(w http.ResponseWriter, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		// headers already sent; log-free best effort
		_ = err
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ── partial templates ────────────────────────────────────────────────────

var statsTmpl = template.Must(template.New("stats").Parse(`
{{range .}}
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800">
  <div class="text-2xl font-semibold text-slate-100">{{.Actors}}</div>
  <div class="text-xs text-slate-400 mt-1">correlated actors</div>
</div>
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800">
  <div class="text-2xl font-semibold text-rose-400">{{.Blocked}}</div>
  <div class="text-xs text-slate-400 mt-1">blocked actors</div>
</div>
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800">
  <div class="text-2xl font-semibold text-fuchsia-400">{{.Confirmed}}</div>
  <div class="text-xs text-slate-400 mt-1">canary-confirmed</div>
</div>
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800">
  <div class="text-2xl font-semibold text-cyan-400">{{.Bundles}}</div>
  <div class="text-xs text-slate-400 mt-1">evidence bundles</div>
</div>
{{end}}`))

func statusBadge(status string) string {
	switch status {
	case model.StatusBlocked:
		return `<span class="px-2 py-0.5 rounded-full text-xs bg-rose-500/15 text-rose-400 border border-rose-500/30">blocked</span>`
	case model.StatusHoneypot:
		return `<span class="px-2 py-0.5 rounded-full text-xs bg-fuchsia-500/15 text-fuchsia-400 border border-fuchsia-500/30">honeypotted</span>`
	default:
		return `<span class="px-2 py-0.5 rounded-full text-xs bg-slate-700/40 text-slate-300 border border-slate-600">observed</span>`
	}
}

func scoreColor(score int) string {
	switch {
	case score >= 75:
		return "bg-rose-500"
	case score >= 50:
		return "bg-amber-500"
	default:
		return "bg-cyan-500"
	}
}

var actorsTmpl = template.Must(template.New("actors").Funcs(template.FuncMap{
	"statusBadge": statusBadge,
	"scoreColor":  scoreColor,
	"ago":         formatAgo,
}).Parse(`
{{if .}}{{range .}}
<tr class="border-t border-slate-800 hover:bg-slate-900/60 cursor-pointer" onclick="showActor('{{.Key}}')">
  <td class="px-4 py-3 font-mono text-xs text-cyan-300">{{printf "%.16s" .Key}}…</td>
  <td class="px-4 py-3">
    <div class="flex items-center gap-2">
      <div class="w-24 h-1.5 rounded-full bg-slate-800 overflow-hidden">
        <div class="score-bar h-full {{scoreColor .Score}}" style="width: {{.Score}}%"></div>
      </div>
      <span class="text-xs {{if ge .Score 75}}text-rose-400{{else}}text-slate-300{{end}}">{{.Score}}</span>
    </div>
  </td>
  <td class="px-4 py-3">{{statusBadge .Status}}</td>
  <td class="px-4 py-3 text-slate-400">{{len .IPs}}</td>
  <td class="px-4 py-3 text-slate-400">{{.EventCount}}</td>
  <td class="px-4 py-3 text-slate-400 text-xs">{{ago .LastSeen}}</td>
</tr>
{{end}}{{else}}
<tr><td colspan="6" class="px-4 py-6 text-slate-500">no correlated actors yet — drop access logs into the ingest directory</td></tr>
{{end}}`))

var actorDetailTmpl = template.Must(template.New("detail").Funcs(template.FuncMap{
	"statusBadge": statusBadge,
	"scoreColor":  scoreColor,
	"join":        func(list []string, sep string) string { return strings.Join(list, sep) },
}).Parse(`
<div class="p-4 rounded-xl bg-slate-950 border border-slate-800">
  <div class="font-mono text-xs text-cyan-300 break-all">{{.Actor.Key}}</div>
  <div class="mt-3 flex items-center gap-3">
    <div class="flex-1 h-2 rounded-full bg-slate-800 overflow-hidden">
      <div class="score-bar h-full {{scoreColor .Actor.Score}}" style="width: {{.Actor.Score}}%"></div>
    </div>
    <span class="text-lg font-semibold">{{.Actor.Score}}/100</span>
    {{statusBadge .Actor.Status}}
    {{if .Actor.Confirmed}}<span class="text-xs text-fuchsia-400">⚡ canary-confirmed</span>{{end}}
  </div>
  <dl class="grid grid-cols-2 gap-2 mt-4 text-xs text-slate-400">
    <div>first seen: {{.Actor.FirstSeen.Format "2006-01-02 15:04:05"}}</div>
    <div>last seen: {{.Actor.LastSeen.Format "2006-01-02 15:04:05"}}</div>
    <div>events: {{.Actor.EventCount}}</div>
    <div>IPs: {{len .Actor.IPs}}</div>
  </dl>
  <div class="mt-2 text-xs font-mono text-slate-500 break-all">{{join .Actor.Ips ", "}}</div>
</div>

<div>
  <h4 class="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Score breakdown</h4>
  {{if .Actor.Factors}}
  <ul class="space-y-2">
    {{range .Actor.Factors}}
    <li class="p-3 rounded-lg bg-slate-950 border border-slate-800">
      <div class="flex items-center justify-between">
        <span class="font-medium text-slate-200">{{.Name}}</span>
        <span class="text-xs font-mono text-cyan-300">+{{.Points}}</span>
      </div>
      <div class="text-xs text-slate-400 mt-1">{{.Detail}}</div>
      <div class="text-[10px] text-slate-600 mt-1">{{.At.Format "15:04:05"}}</div>
    </li>
    {{end}}
  </ul>
  {{else}}
  <p class="text-slate-500 text-xs">no factors awarded yet</p>
  {{end}}
</div>

<div>
  <h4 class="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">Recent events</h4>
  {{if .Events}}
  <div class="overflow-x-auto rounded-lg border border-slate-800">
    <table class="w-full text-xs">
      <thead class="bg-slate-950 text-slate-500">
        <tr><th class="text-left px-3 py-2">time</th><th class="text-left px-3 py-2">ip</th><th class="text-left px-3 py-2">request</th><th class="text-left px-3 py-2">status</th></tr>
      </thead>
      <tbody>
        {{range .Events}}
        <tr class="border-t border-slate-800/60">
          <td class="px-3 py-1.5 text-slate-500">{{.Timestamp.Format "15:04:05"}}</td>
          <td class="px-3 py-1.5 font-mono text-slate-400">{{.SourceIP}}</td>
          <td class="px-3 py-1.5 font-mono text-slate-300">{{.Method}} {{.Path}}{{if .Query}}?{{.Query}}{{end}}</td>
          <td class="px-3 py-1.5 text-slate-400">{{.StatusCode}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{else}}
  <p class="text-slate-500 text-xs">no events stored</p>
  {{end}}
</div>`))

var bundlesTmpl = template.Must(template.New("bundles").Parse(`
{{if .}}{{range .}}
<tr class="border-t border-slate-800 hover:bg-slate-900/60">
  <td class="px-4 py-3 font-mono text-xs text-cyan-300">{{printf "%.12s" .BundleID}}…</td>
  <td class="px-4 py-3 font-mono text-xs text-slate-400">{{printf "%.12s" .ActorKey}}…</td>
  <td class="px-4 py-3 {{if ge .Score 75}}text-rose-400{{else}}text-slate-300{{end}}">{{.Score}}</td>
  <td class="px-4 py-3 font-mono text-[10px] text-slate-500">{{printf "%.24s" .SHA256}}…</td>
  <td class="px-4 py-3 text-xs text-slate-400">{{.GeneratedAt.Format "2006-01-02 15:04:05"}}</td>
</tr>
{{end}}{{else}}
<tr><td colspan="5" class="px-4 py-6 text-slate-500">no evidence bundles yet</td></tr>
{{end}}`))
