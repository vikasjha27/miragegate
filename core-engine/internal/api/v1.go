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
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/forwarder"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/notifier"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/stix"
	"github.com/miragegate/miragegate/core-engine/internal/store"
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
// Query params: q (actor IP or key substring), status, min_score,
// confirmed (1 = canary-confirmed only — the dashboard quick-filter pills).
func (s *Server) v1Actors(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	confirmedOnly := r.URL.Query().Get("confirmed") == "1"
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
		if confirmedOnly && !row.Confirmed {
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

// maskSecret reports whether a secret is set and its masked display form.
func maskSecret(secret string) (bool, string) {
	if secret == "" {
		return false, ""
	}
	if len(secret) > 4 {
		return true, "••••" + secret[len(secret)-4:]
	}
	return true, "••••"
}

// settingInt reads an integer setting with a default.
func settingInt(st store.StateStore, key string, def int) int {
	if st != nil {
		if v, ok := st.GetSetting(key); ok {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
	}
	return def
}

// settingBool reads a boolean setting with a default.
func settingBool(st store.StateStore, key string, def bool) bool {
	if st != nil {
		if v, ok := st.GetSetting(key); ok {
			switch strings.ToLower(v) {
			case "1", "true", "on", "yes":
				return true
			case "0", "false", "off", "no":
				return false
			}
		}
	}
	return def
}

func (s *Server) settingsSnapshot() map[string]any {
	snap := map[string]any{
		"action_mode":         string(s.Engine.Mode()),
		"detection_threshold": s.Corr.Threshold(),
	}

	// detection webhook
	url, secret := s.Engine.WebhookConfig()
	configured, masked := maskSecret(secret)
	snap["webhook_url"] = url
	snap["webhook_secret_configured"] = configured
	snap["webhook_secret_masked"] = masked

	// cloudflare edge pusher
	cfToken, cfAccount, cfList := s.Engine.CloudflareConfig()
	cfConfigured, cfMasked := maskSecret(cfToken)
	snap["cf_account_id"] = cfAccount
	snap["cf_list_id"] = cfList
	snap["cf_api_token_configured"] = cfConfigured
	snap["cf_api_token_masked"] = cfMasked

	// trusted allowlist
	allowlist := strings.Join(correlator.DefaultAllowlistCIDRs, ", ")
	if s.Store != nil {
		if v, ok := s.Store.GetSetting("allowlist_cidrs"); ok {
			allowlist = v
		}
	}
	snap["allowlist_cidrs"] = allowlist

	// detection & tuning (v1.2.0)
	t := s.Corr.ScorerTuning()
	snap["window_minutes"] = int(s.Corr.Window().Minutes())
	snap["llm_cadence_min_sec"] = int(t.CadenceMinGap.Seconds())
	snap["llm_cadence_max_sec"] = int(t.CadenceMaxGap.Seconds())
	snap["proxy_hop_count"] = t.VelocityMinIPs
	snap["weight_cadence"] = t.CadencePoints
	snap["weight_mutation"] = t.MutationPoints
	snap["weight_velocity"] = t.VelocityPoints
	snap["weight_recon"] = t.ReconPoints
	snap["weight_stealth"] = t.StealthPoints
	snap["event_retention_days"] = settingInt(s.Store, "event_retention_days", 90)

	// SIEM forwarder (v1.2.0)
	siem := forwarder.Config{}
	if s.Forwarder != nil {
		siem = s.Forwarder.Config()
	}
	siemAuthConfigured, siemAuthMasked := maskSecret(siem.HTTPAuth)
	snap["siem_cef_enabled"] = siem.CEFEnabled
	snap["siem_cef_addr"] = siem.CEFAddr
	snap["siem_http_enabled"] = siem.HTTPEnabled
	snap["siem_http_url"] = siem.HTTPURL
	snap["siem_http_auth_configured"] = siemAuthConfigured
	snap["siem_http_auth_masked"] = siemAuthMasked
	snap["siem_http_skip_verify"] = siem.HTTPSkipTLS

	// alert notifications (v1.2.0)
	ntf := notifier.Config{}
	if s.Notifier != nil {
		ntf = s.Notifier.Config()
	}
	genericConfigured, genericMasked := maskSecret(ntf.GenericSecret)
	snap["notify_slack_url"] = ntf.SlackURL
	snap["notify_discord_url"] = ntf.DiscordURL
	snap["notify_teams_url"] = ntf.TeamsURL
	snap["notify_generic_url"] = ntf.GenericURL
	snap["notify_generic_secret_configured"] = genericConfigured
	snap["notify_generic_secret_masked"] = genericMasked
	snap["notification_cooldown_min"] = ntf.CooldownMinutes
	snap["notify_on_confirmed"] = ntf.NotifyOnConfirmed
	snap["notify_on_canary"] = ntf.NotifyOnCanary

	return snap
}

// settingsRequest is the full settings mutation payload (v1.2.0 tabs).
// Pointer fields distinguish "absent" (keep current) from "sent".
type settingsRequest struct {
	// Enforcement & Edge
	ActionMode     *string `json:"action_mode"`
	AllowlistCIDRs *string `json:"allowlist_cidrs"`
	CFApiToken     *string `json:"cf_api_token"`
	CFAccountID    *string `json:"cf_account_id"`
	CFListID       *string `json:"cf_list_id"`
	// Detection & Tuning
	DetectionThreshold *int `json:"detection_threshold"`
	WindowMinutes      *int `json:"window_minutes"`
	CadenceMinSec      *int `json:"llm_cadence_min_sec"`
	CadenceMaxSec      *int `json:"llm_cadence_max_sec"`
	ProxyHopCount      *int `json:"proxy_hop_count"`
	WeightCadence      *int `json:"weight_cadence"`
	WeightMutation     *int `json:"weight_mutation"`
	WeightVelocity     *int `json:"weight_velocity"`
	WeightRecon        *int `json:"weight_recon"`
	WeightStealth      *int `json:"weight_stealth"`
	// SIEM & Notifications
	WebhookURL          *string `json:"webhook_url"`
	WebhookSecret       *string `json:"webhook_secret"`
	SIEMCEFEnabled      *bool   `json:"siem_cef_enabled"`
	SIEMCEFAddr         *string `json:"siem_cef_addr"`
	SIEMHTTPEnabled     *bool   `json:"siem_http_enabled"`
	SIEMHTTPURL         *string `json:"siem_http_url"`
	SIEMHTTPAuth        *string `json:"siem_http_auth"`
	SIEMHTTPSkipVerify  *bool   `json:"siem_http_skip_verify"`
	NotifySlackURL      *string `json:"notify_slack_url"`
	NotifyDiscordURL    *string `json:"notify_discord_url"`
	NotifyTeamsURL      *string `json:"notify_teams_url"`
	NotifyGenericURL    *string `json:"notify_generic_url"`
	NotifyGenericSecret *string `json:"notify_generic_secret"`
	NotifyCooldownMin   *int    `json:"notification_cooldown_min"`
	NotifyOnConfirmed   *bool   `json:"notify_on_confirmed"`
	NotifyOnCanary      *bool   `json:"notify_on_canary"`
	// Security & Maintenance
	RetentionDays *int `json:"event_retention_days"`
}

// v1PostSettings applies and persists configuration changes to SQLite.
//
// Two-phase: EVERY field is validated before ANY field is applied, so an
// invalid value can never leave the engine half-reconfigured. Secret fields
// (webhook_secret, cf_api_token, siem_http_auth, notify_generic_secret)
// follow keep-if-empty semantics: send a non-empty value to rotate.
func (s *Server) v1PostSettings(w http.ResponseWriter, r *http.Request) {
	var body settingsRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	fail := func(msg string) {
		http.Error(w, msg, http.StatusBadRequest)
	}

	// ── validation phase (nothing applied yet) ─────────────────────────
	if body.ActionMode != nil {
		switch reactor.Mode(*body.ActionMode) {
		case reactor.ModeObserve, reactor.ModeBlock, reactor.ModeHoneypot:
		default:
			fail("action_mode must be observe|block|honeypot")
			return
		}
	}
	if body.DetectionThreshold != nil && (*body.DetectionThreshold < 0 || *body.DetectionThreshold > 100) {
		fail("detection_threshold must be 0–100")
		return
	}
	if body.WindowMinutes != nil && (*body.WindowMinutes < 1 || *body.WindowMinutes > 1440) {
		fail("window_minutes must be 1–1440")
		return
	}
	if body.RetentionDays != nil && (*body.RetentionDays < 1 || *body.RetentionDays > 3650) {
		fail("event_retention_days must be 1–3650")
		return
	}
	if body.NotifyCooldownMin != nil && (*body.NotifyCooldownMin < 0 || *body.NotifyCooldownMin > 1440) {
		fail("notification_cooldown_min must be 0–1440")
		return
	}
	if body.ProxyHopCount != nil && (*body.ProxyHopCount < 2 || *body.ProxyHopCount > 1000) {
		fail("proxy_hop_count must be 2–1000")
		return
	}
	for name, v := range map[string]*int{
		"weight_cadence": body.WeightCadence, "weight_mutation": body.WeightMutation,
		"weight_velocity": body.WeightVelocity, "weight_recon": body.WeightRecon,
		"weight_stealth": body.WeightStealth,
	} {
		if v != nil && (*v < 0 || *v > 100) {
			fail(name + " must be 0–100")
			return
		}
	}
	// Merged tuning (current values + overrides) must validate as a whole.
	tuning := s.Corr.ScorerTuning()
	tuningChanged := false
	if body.WeightCadence != nil {
		tuning.CadencePoints = *body.WeightCadence
		tuningChanged = true
	}
	if body.WeightMutation != nil {
		tuning.MutationPoints = *body.WeightMutation
		tuningChanged = true
	}
	if body.WeightVelocity != nil {
		tuning.VelocityPoints = *body.WeightVelocity
		tuningChanged = true
	}
	if body.WeightRecon != nil {
		tuning.ReconPoints = *body.WeightRecon
		tuningChanged = true
	}
	if body.WeightStealth != nil {
		tuning.StealthPoints = *body.WeightStealth
		tuningChanged = true
	}
	if body.CadenceMinSec != nil {
		if *body.CadenceMinSec < 1 || *body.CadenceMinSec > 3600 {
			fail("llm_cadence_min_sec must be 1–3600")
			return
		}
		tuning.CadenceMinGap = time.Duration(*body.CadenceMinSec) * time.Second
		tuningChanged = true
	}
	if body.CadenceMaxSec != nil {
		if *body.CadenceMaxSec < 1 || *body.CadenceMaxSec > 3600 {
			fail("llm_cadence_max_sec must be 1–3600")
			return
		}
		tuning.CadenceMaxGap = time.Duration(*body.CadenceMaxSec) * time.Second
		tuningChanged = true
	}
	if body.ProxyHopCount != nil {
		tuning.VelocityMinIPs = *body.ProxyHopCount
		tuningChanged = true
	}
	if tuningChanged {
		if err := tuning.Validate(); err != nil {
			fail(err.Error())
			return
		}
	}

	var cidrs []string
	if body.AllowlistCIDRs != nil {
		cidrs = splitCIDRs(*body.AllowlistCIDRs)
		if err := validateCIDRs(cidrs); err != nil {
			fail(err.Error())
			return
		}
	}
	if body.SIEMCEFAddr != nil && *body.SIEMCEFAddr != "" {
		addr := *body.SIEMCEFAddr
		if !strings.HasPrefix(addr, "tcp://") && !strings.HasPrefix(addr, "udp://") {
			fail("siem_cef_addr must start with tcp:// or udp://")
			return
		}
	}

	// ── application phase ───────────────────────────────────────────────
	persist := func(key, value string) {
		if s.Store != nil {
			_ = s.Store.SetSetting(key, value)
		}
	}

	policyChanged := false
	if body.ActionMode != nil {
		mode := reactor.Mode(*body.ActionMode)
		s.Engine.SetMode(mode)
		persist("reactor_mode", string(mode))
		policyChanged = true
	}
	if body.DetectionThreshold != nil {
		s.Corr.SetThreshold(*body.DetectionThreshold)
		persist("detection_threshold", strconv.Itoa(*body.DetectionThreshold))
		policyChanged = true
	}
	if body.AllowlistCIDRs != nil {
		_ = s.Corr.SetAllowlist(cidrs) // pre-validated
		persist("allowlist_cidrs", strings.Join(cidrs, ", "))
	}
	if tuningChanged {
		_ = s.Corr.SetTuning(tuning) // pre-validated
		persist("weight_cadence", strconv.Itoa(tuning.CadencePoints))
		persist("weight_mutation", strconv.Itoa(tuning.MutationPoints))
		persist("weight_velocity", strconv.Itoa(tuning.VelocityPoints))
		persist("weight_recon", strconv.Itoa(tuning.ReconPoints))
		persist("weight_stealth", strconv.Itoa(tuning.StealthPoints))
		persist("llm_cadence_min_sec", strconv.Itoa(int(tuning.CadenceMinGap.Seconds())))
		persist("llm_cadence_max_sec", strconv.Itoa(int(tuning.CadenceMaxGap.Seconds())))
		persist("proxy_hop_count", strconv.Itoa(tuning.VelocityMinIPs))
	}
	if body.WindowMinutes != nil {
		s.Corr.SetWindow(time.Duration(*body.WindowMinutes) * time.Minute)
		persist("window_minutes", strconv.Itoa(*body.WindowMinutes))
	}
	if body.RetentionDays != nil {
		persist("event_retention_days", strconv.Itoa(*body.RetentionDays))
	}

	// Detection webhook (secret: keep-if-empty).
	webhookChanged := false
	curURL, curSecret := s.Engine.WebhookConfig()
	if body.WebhookURL != nil {
		curURL = *body.WebhookURL
		webhookChanged = true
		persist("webhook_url", curURL)
	}
	if body.WebhookSecret != nil && *body.WebhookSecret != "" {
		curSecret = *body.WebhookSecret
		webhookChanged = true
		persist("webhook_secret", curSecret)
	}
	if webhookChanged {
		s.Engine.SetWebhook(curURL, curSecret)
	}

	// Cloudflare edge pusher (token: keep-if-empty; IDs may be cleared).
	cfChanged := false
	curCFToken, curCFAccount, curCFList := s.Engine.CloudflareConfig()
	if body.CFApiToken != nil && *body.CFApiToken != "" {
		curCFToken = *body.CFApiToken
		cfChanged = true
		persist("cf_api_token", curCFToken)
	}
	if body.CFAccountID != nil {
		curCFAccount = *body.CFAccountID
		cfChanged = true
		persist("cf_account_id", curCFAccount)
	}
	if body.CFListID != nil {
		curCFList = *body.CFListID
		cfChanged = true
		persist("cf_list_id", curCFList)
	}
	if cfChanged {
		s.Engine.SetCloudflare(curCFToken, curCFAccount, curCFList)
	}

	// SIEM forwarder (auth header: keep-if-empty).
	if s.Forwarder != nil && body.anySIEM() {
		scfg := s.Forwarder.Config()
		if body.SIEMCEFEnabled != nil {
			scfg.CEFEnabled = *body.SIEMCEFEnabled
			persist("siem_cef_enabled", boolStr(scfg.CEFEnabled))
		}
		if body.SIEMCEFAddr != nil {
			scfg.CEFAddr = *body.SIEMCEFAddr
			persist("siem_cef_addr", scfg.CEFAddr)
		}
		if body.SIEMHTTPEnabled != nil {
			scfg.HTTPEnabled = *body.SIEMHTTPEnabled
			persist("siem_http_enabled", boolStr(scfg.HTTPEnabled))
		}
		if body.SIEMHTTPURL != nil {
			scfg.HTTPURL = *body.SIEMHTTPURL
			persist("siem_http_url", scfg.HTTPURL)
		}
		if body.SIEMHTTPAuth != nil && *body.SIEMHTTPAuth != "" {
			scfg.HTTPAuth = *body.SIEMHTTPAuth
			persist("siem_http_auth", scfg.HTTPAuth)
		}
		if body.SIEMHTTPSkipVerify != nil {
			scfg.HTTPSkipTLS = *body.SIEMHTTPSkipVerify
			persist("siem_http_skip_verify", boolStr(scfg.HTTPSkipTLS))
		}
		s.Forwarder.SetConfig(scfg)
	}

	// Alert notifications (generic secret: keep-if-empty).
	if s.Notifier != nil && body.anyNotify() {
		ncfg := s.Notifier.Config()
		if body.NotifySlackURL != nil {
			ncfg.SlackURL = *body.NotifySlackURL
			persist("notify_slack_url", ncfg.SlackURL)
		}
		if body.NotifyDiscordURL != nil {
			ncfg.DiscordURL = *body.NotifyDiscordURL
			persist("notify_discord_url", ncfg.DiscordURL)
		}
		if body.NotifyTeamsURL != nil {
			ncfg.TeamsURL = *body.NotifyTeamsURL
			persist("notify_teams_url", ncfg.TeamsURL)
		}
		if body.NotifyGenericURL != nil {
			ncfg.GenericURL = *body.NotifyGenericURL
			persist("notify_generic_url", ncfg.GenericURL)
		}
		if body.NotifyGenericSecret != nil && *body.NotifyGenericSecret != "" {
			ncfg.GenericSecret = *body.NotifyGenericSecret
			persist("notify_generic_secret", ncfg.GenericSecret)
		}
		if body.NotifyCooldownMin != nil {
			ncfg.CooldownMinutes = *body.NotifyCooldownMin
			persist("notification_cooldown_min", strconv.Itoa(ncfg.CooldownMinutes))
		}
		if body.NotifyOnConfirmed != nil {
			ncfg.NotifyOnConfirmed = *body.NotifyOnConfirmed
			persist("notify_on_confirmed", boolStr(ncfg.NotifyOnConfirmed))
		}
		if body.NotifyOnCanary != nil {
			ncfg.NotifyOnCanary = *body.NotifyOnCanary
			persist("notify_on_canary", boolStr(ncfg.NotifyOnCanary))
		}
		s.Notifier.SetConfig(ncfg)
	}

	// Policy changed (action mode and/or threshold): immediately re-evaluate
	// every stored actor against the new policy and rewrite the exported
	// Nginx/Caddy map — UI toggles take effect without new traffic. Live
	// correlator sessions sync through Corr.SetStatus. A map failure is
	// surfaced as a response warning (settings are already committed).
	mapWarning := ""
	if policyChanged {
		syncLive := func(key, status string) { s.Corr.SetStatus(key, status) }
		if _, err := s.Engine.ApplyPolicy(s.Corr.Threshold(), syncLive); err != nil {
			mapWarning = "map regeneration failed: " + err.Error()
		}
	}

	resp := s.settingsSnapshot()
	if mapWarning != "" {
		resp["map_warning"] = mapWarning
	}
	writeJSON(w, http.StatusOK, resp)
}

func (b settingsRequest) anySIEM() bool {
	return b.SIEMCEFEnabled != nil || b.SIEMCEFAddr != nil ||
		b.SIEMHTTPEnabled != nil || b.SIEMHTTPURL != nil ||
		b.SIEMHTTPAuth != nil || b.SIEMHTTPSkipVerify != nil
}

func (b settingsRequest) anyNotify() bool {
	return b.NotifySlackURL != nil || b.NotifyDiscordURL != nil ||
		b.NotifyTeamsURL != nil || b.NotifyGenericURL != nil ||
		b.NotifyGenericSecret != nil || b.NotifyCooldownMin != nil ||
		b.NotifyOnConfirmed != nil || b.NotifyOnCanary != nil
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// validateCIDRs checks allowlist entries without mutating any state.
func validateCIDRs(cidrs []string) error {
	for _, c := range cidrs {
		if !strings.Contains(c, "/") {
			if net.ParseIP(c) == nil {
				return fmt.Errorf("invalid allowlist entry %q", c)
			}
			continue
		}
		if _, _, err := net.ParseCIDR(c); err != nil {
			return fmt.Errorf("invalid allowlist CIDR %q", c)
		}
	}
	return nil
}

// ── SIEM / notification test + maintenance ───────────────────────────────

// v1TestSIEM sends a synthetic test event through the configured SIEM sinks
// and returns live per-sink success/error feedback.
func (s *Server) v1TestSIEM(w http.ResponseWriter, r *http.Request) {
	if s.Forwarder == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "SIEM forwarder unavailable"})
		return
	}
	if !s.Forwarder.AnySinkEnabled() {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "no SIEM sink configured — enable CEF syslog and/or HTTP/HEC forwarding first",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	results := s.Forwarder.Test(ctx)
	ok := false
	for _, res := range results {
		if res.OK {
			ok = true
		}
	}
	status := http.StatusOK
	if !ok {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]any{
		"ok": ok, "results": results, "stats": s.Forwarder.Stats(),
	})
}

// v1TestNotification sends a synthetic test alert through every configured
// channel and returns live per-channel feedback (bypasses cooldowns).
func (s *Server) v1TestNotification(w http.ResponseWriter, r *http.Request) {
	if s.Notifier == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "notifier unavailable"})
		return
	}
	if !s.Notifier.AnyChannelEnabled() {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "no alert channel configured — set a Slack/Discord/Teams/generic webhook URL first",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	results := s.Notifier.Test(ctx)
	ok := false
	for _, res := range results {
		if res.OK {
			ok = true
		}
	}
	status := http.StatusOK
	if !ok {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]any{
		"ok": ok, "results": results, "stats": s.Notifier.Stats(),
	})
}

// v1PruneEvents deletes stored events older than the retention window
// (manual "Prune Old Events" action). Evidence bundles are never pruned —
// they are append-only forensic artifacts.
func (s *Server) v1PruneEvents(w http.ResponseWriter, r *http.Request) {
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}
	days := settingInt(s.Store, "event_retention_days", 90)
	if r.ContentLength > 0 {
		var body struct {
			Days *int `json:"days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.Days != nil {
			days = *body.Days
		}
	}
	if days < 1 || days > 3650 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "days must be 1–3650"})
		return
	}
	deleted, err := s.Store.PruneEventsBefore(time.Now().UTC().AddDate(0, 0, -days))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "prune failed: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "days": days, "deleted": deleted,
	})
}

// splitCIDRs splits an allowlist setting on commas, newlines, spaces and
// semicolons, trimming empties.
func splitCIDRs(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == ';' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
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
