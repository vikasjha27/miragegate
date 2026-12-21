// v1.go implements the MirageGate v1 REST + HTMX API: live KPI stats, the
// filterable Threat Radar, the forensic actor detail view, manual action
// overrides, the persisted settings panel, authenticated honeypot telemetry
// ingestion, and STIX 2.1 IOC export.
//
// Content negotiation: HTMX requests and browsers receive HTML fragments;
// programmatic clients receive JSON via `?format=json` or
// `Accept: application/json`.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/stix"
)

// wantsJSON reports whether the client asked for JSON rather than an HTML
// fragment. HTMX and direct browser navigation get HTML.
func wantsJSON(r *http.Request) bool {
	switch r.URL.Query().Get("format") {
	case "json":
		return true
	case "html":
		return false
	}
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "application/json") &&
		!strings.Contains(accept, "text/html")
}

// ── KPI stats ─────────────────────────────────────────────────────────────

// v1Stats serves the live KPI cards (HTML fragment for HTMX polling, or JSON).
func (s *Server) v1Stats(w http.ResponseWriter, r *http.Request) {
	rows := s.Corr.ActorRows()
	active := len(rows)
	clusters, trapped := 0, 0
	for _, row := range rows {
		if hasFactor(row.Factors, correlator.FactorVelocity) || len(row.IPs) >= 3 {
			clusters++
		}
		if row.Status == model.StatusHoneypot {
			trapped++
		}
	}
	stats := map[string]any{
		"active_actors":    active,
		"proxy_clusters":   clusters,
		"honeypot_trapped": trapped,
		"canary_alerts":    s.Corr.CanaryAlerts(),
		"generated_at":     time.Now().UTC(),
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, stats)
		return
	}
	writePartial(w, statsV1Tmpl, stats)
}

func hasFactor(factors []model.ScoreFactor, id string) bool {
	for _, f := range factors {
		if f.ID == id {
			return true
		}
	}
	return false
}

// ── threat radar ──────────────────────────────────────────────────────────

// v1Actors serves the filterable Threat Radar table.
// Query params: q (actor IP or key substring), status, min_score.
func (s *Server) v1Actors(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	minScore := 0
	if v := r.URL.Query().Get("min_score"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			minScore = n
		}
	}

	rows := s.Corr.ActorRows()
	filtered := make([]correlator.ActorRow, 0, len(rows))
	for _, row := range rows {
		if status != "" && row.Status != status {
			continue
		}
		if minScore > 0 && row.Score < minScore {
			continue
		}
		if q != "" && !matchesQuery(row, q) {
			continue
		}
		filtered = append(filtered, row)
	}

	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, filtered)
		return
	}
	writePartial(w, radarTmpl, filtered)
}

func matchesQuery(row correlator.ActorRow, q string) bool {
	if strings.Contains(strings.ToLower(row.Key), q) {
		return true
	}
	if strings.Contains(strings.ToLower(row.TopPath), q) {
		return true
	}
	for _, ip := range row.IPs {
		if strings.Contains(ip, q) {
			return true
		}
	}
	return false
}

// ── actor detail (forensic timeline) ──────────────────────────────────────

// v1ActorDetail serves the slide-over detail view: Probe → Pause → Pivot
// timeline, latency deltas, payload mutation diffs, and the signed evidence
// bundle download link.
func (s *Server) v1ActorDetail(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	detail, ok := s.Corr.SessionDetail(id)
	if !ok {
		http.Error(w, "actor not found", http.StatusNotFound)
		return
	}
	bundleID := s.latestBundleID(id)

	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"detail":    detail,
			"bundle_id": bundleID,
		})
		return
	}
	writePartial(w, detailV1Tmpl, detailViewData{
		ID:       id,
		Detail:   detail,
		BundleID: bundleID,
		Groups:   groupMutations(detail.Mutations),
	})
}

// v1ActorBundleDownload serves the latest signed JSON evidence bundle for an
// actor as a file download.
func (s *Server) v1ActorBundleDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	b := s.latestBundle(id)
	if b == nil {
		http.Error(w, "no evidence bundle for this actor yet", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=\"mg_bundle_%s.json\"", truncID(b.BundleID, 12)))
	_ = json.NewEncoder(w).Encode(b)
}

// latestBundleID returns the newest bundle id for an actor ("" when none).
func (s *Server) latestBundleID(actorKey string) string {
	if b := s.latestBundle(actorKey); b != nil {
		return b.BundleID
	}
	return ""
}

// latestBundle returns the newest evidence bundle for an actor, or nil.
func (s *Server) latestBundle(actorKey string) *model.EvidenceBundle {
	if s.Store == nil {
		return nil
	}
	bundles, err := s.Store.ListBundles()
	if err != nil {
		return nil
	}
	var newest *model.EvidenceBundle
	for i := range bundles {
		b := bundles[i]
		if b.ActorKey != actorKey {
			continue
		}
		if newest == nil || b.GeneratedAt.After(newest.GeneratedAt) {
			bundle := b
			newest = &bundle
		}
	}
	return newest
}

// ── manual action override ────────────────────────────────────────────────

// v1ActorAction forces an actor into honeypot, block, or clear (monitor).
func (s *Server) v1ActorAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	status, err := s.Engine.ApplyManualAction(id, body.Action)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.Corr.SetStatus(id, status)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"actor_key": id,
		"status":    status,
	})
}

// ── settings panel ────────────────────────────────────────────────────────

// handleSettingsPage serves the embedded settings panel (same navbar as /).
func (s *Server) handleSettingsPage(w http.ResponseWriter, _ *http.Request) {
	s.renderPage(w, "settings.html", "settings")
}

// v1GetSettings returns the current live configuration (webhook secret is
// masked — only its last four characters are disclosed).
func (s *Server) v1GetSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.settingsSnapshot())
}

func (s *Server) settingsSnapshot() map[string]any {
	url, secret := s.Engine.WebhookConfig()
	configured := secret != ""
	masked := ""
	if configured {
		if len(secret) > 4 {
			masked = "••••" + secret[len(secret)-4:]
		} else {
			masked = "••••"
		}
	}
	return map[string]any{
		"action_mode":               string(s.Engine.Mode()),
		"detection_threshold":       s.Corr.Threshold(),
		"webhook_url":               url,
		"webhook_secret_configured": configured,
		"webhook_secret_masked":     masked,
	}
}

// v1PostSettings applies and persists configuration changes to SQLite.
// An empty/omitted webhook_secret keeps the existing secret.
func (s *Server) v1PostSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ActionMode         *string `json:"action_mode"`
		DetectionThreshold *int    `json:"detection_threshold"`
		WebhookURL         *string `json:"webhook_url"`
		WebhookSecret      *string `json:"webhook_secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	if body.ActionMode != nil {
		mode := reactor.Mode(*body.ActionMode)
		switch mode {
		case reactor.ModeObserve, reactor.ModeBlock, reactor.ModeHoneypot:
		default:
			http.Error(w, "action_mode must be observe|block|honeypot", http.StatusBadRequest)
			return
		}
		s.Engine.SetMode(mode)
		if s.Store != nil {
			_ = s.Store.SetSetting("reactor_mode", string(mode))
		}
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

	// Policy changed (action mode and/or threshold): immediately re-evaluate
	// every stored actor against the new policy and rewrite the exported
	// Nginx/Caddy map — toggling observe → honeypot in the UI takes effect
	// without waiting for new traffic. Live correlator sessions are synced
	// through Corr.SetStatus. Settings are already committed at this point,
	// so a map failure is surfaced as a response warning, not an error.
	mapWarning := ""
	if body.ActionMode != nil || body.DetectionThreshold != nil {
		syncLive := func(key, status string) { s.Corr.SetStatus(key, status) }
		if _, err := s.Engine.ApplyPolicy(s.Corr.Threshold(), syncLive); err != nil {
			mapWarning = "map regeneration failed: " + err.Error()
		}
	}

	webhookChanged := false
	curURL, curSecret := s.Engine.WebhookConfig()
	if body.WebhookURL != nil {
		curURL = *body.WebhookURL
		webhookChanged = true
		if s.Store != nil {
			_ = s.Store.SetSetting("webhook_url", curURL)
		}
	}
	if body.WebhookSecret != nil && *body.WebhookSecret != "" {
		curSecret = *body.WebhookSecret
		webhookChanged = true
		if s.Store != nil {
			_ = s.Store.SetSetting("webhook_secret", curSecret)
		}
	}
	if webhookChanged {
		s.Engine.SetWebhook(curURL, curSecret)
	}

	resp := s.settingsSnapshot()
	if mapWarning != "" {
		resp["map_warning"] = mapWarning
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── honeypot telemetry ingestion ──────────────────────────────────────────

// honeypotEvent is the live telemetry / canary trigger payload posted by
// miragegate-honeypot, authenticated via the X-Mirage-Secret header.
type honeypotEvent struct {
	Type          string `json:"type"` // "telemetry" | "canary"
	IP            string `json:"ip"`
	UserAgent     string `json:"user_agent"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Query         string `json:"query,omitempty"`
	CredentialHit bool   `json:"credential_hit"`
	Detail        string `json:"detail,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
}

// v1HoneypotEvents receives authenticated telemetry and canary triggers from
// the honeypot container. Canary credential hits award the +100 Instant
// Confirmation; plain telemetry is attached to the matching actor timeline.
func (s *Server) v1HoneypotEvents(w http.ResponseWriter, r *http.Request) {
	got := r.Header.Get("X-Mirage-Secret")
	if s.CanaryToken == "" ||
		subtle.ConstantTimeCompare([]byte(got), []byte(s.CanaryToken)) != 1 {
		http.Error(w, "invalid X-Mirage-Secret", http.StatusUnauthorized)
		return
	}
	var ev honeypotEvent
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	at := time.Now().UTC()
	if ev.Timestamp != "" {
		if t, err := time.Parse(time.RFC3339, ev.Timestamp); err == nil {
			at = t.UTC()
		}
	}

	if ev.CredentialHit || strings.EqualFold(ev.Type, "canary") {
		det := s.Corr.ConfirmCanary(ev.IP, ev.UserAgent, ev.Path, ev.Detail)
		if det == nil {
			http.Error(w, "canary could not be correlated", http.StatusUnprocessableEntity)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"confirmed": true,
			"actor_key": det.ActorKey,
			"score":     det.Score,
			"bundle_id": det.BundleID,
		})
		return
	}

	s.Corr.AttachHoneypotEvent(ev.IP, ev.UserAgent, ev.Method, ev.Path, at)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":        true,
		"confirmed": false,
	})
}

// ── STIX export ───────────────────────────────────────────────────────────

// v1ExportSTIX exports the actor's captured IOCs as a STIX 2.1 bundle.
func (s *Server) v1ExportSTIX(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "actor_id")
	detail, ok := s.Corr.SessionDetail(id)
	if !ok {
		http.Error(w, "actor not found", http.StatusNotFound)
		return
	}

	seen := map[string]bool{}
	var userAgents []string
	for _, t := range detail.Timeline {
		if t.UserAgent != "" && !seen[t.UserAgent] {
			seen[t.UserAgent] = true
			userAgents = append(userAgents, t.UserAgent)
		}
	}
	sort.Strings(userAgents)

	bundle := stix.Build(stix.ActorData{
		ActorKey:      id,
		IPs:           detail.Actor.IPs,
		UserAgents:    userAgents,
		FirstSeen:     detail.Actor.FirstSeen,
		LastSeen:      detail.Actor.LastSeen,
		ObservedCount: detail.Actor.EventCount,
		Score:         detail.Actor.Score,
		Status:        detail.Actor.Status,
		TopPath:       detail.TopPath,
	}, time.Now())

	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=\"mg_stix_%s.json\"", truncID(id, 12)))
	writeJSON(w, http.StatusOK, bundle)
}

func truncID(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
