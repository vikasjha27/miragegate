// v1_suppression.go implements the Authorized Red-Team Alert Suppression API
// (v1.3.0): time-bound or scoped suppression windows persisted in SQLite,
// evaluated by the correlator on every event, with quick presets, an
// "End Suppression Now" kill switch, and masked header secrets.
package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── views + cache reload ─────────────────────────────────────────────────

// suppressionView renders a rule for the UI. The header secret is never
// disclosed in full — only its masked tail (same policy as every other
// secret in the settings panel).
func suppressionView(r model.SuppressionRule) map[string]any {
	configured, masked := maskSecret(r.HeaderSecret)
	view := map[string]any{
		"id":                       r.ID,
		"label":                    r.Label,
		"enabled":                  r.Enabled,
		"mode":                     r.Mode,
		"cidr_list":                r.CIDRList,
		"header_secret_configured": configured,
		"header_secret_masked":     masked,
		"created_at":               r.CreatedAt,
		"active":                   r.SuppressionActive(time.Now().UTC()),
	}
	if r.ExpiresAt != nil {
		view["expires_at"] = *r.ExpiresAt
	}
	return view
}

// reloadSuppressionRules refreshes the correlator's in-memory snapshot from
// the store after every mutation (and at read time for freshness).
func (s *Server) reloadSuppressionRules() []model.SuppressionRule {
	var rules []model.SuppressionRule
	if s.Store != nil {
		if stored, err := s.Store.ListSuppressionRules(); err == nil {
			rules = stored
		}
	}
	s.Corr.SetSuppressionRules(rules)
	return rules
}

// ── endpoints ────────────────────────────────────────────────────────────

// v1ListSuppression returns every rule plus the live active status.
func (s *Server) v1ListSuppression(w http.ResponseWriter, _ *http.Request) {
	rules := s.reloadSuppressionRules()
	views := make([]map[string]any, 0, len(rules))
	active := false
	for _, r := range rules {
		views = append(views, suppressionView(r))
		if r.SuppressionActive(time.Now().UTC()) {
			active = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":    views,
		"active":   active,
		"bypasses": s.Corr.SuppressionBypasses(),
	})
}

// v1CreateSuppression mints a suppression window. Scope is mandatory (CIDRs
// and/or the red-team header secret) — an unscoped rule can never mute the
// whole program.
func (s *Server) v1CreateSuppression(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label        string  `json:"label"`
		Mode         string  `json:"mode"`
		CIDRList     string  `json:"cidr_list"`
		HeaderSecret string  `json:"header_secret"`
		ExpiresAt    *string `json:"expires_at"` // RFC3339 (UTC)
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	label := body.Label
	if label == "" {
		label = "Authorized Red Team Drill"
	}
	mode := body.Mode
	if mode == "" {
		mode = model.SuppressionMuteAlerts
	}
	if mode != model.SuppressionMuteAlerts && mode != model.SuppressionBypassAll {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "mode must be mute_alerts|bypass_all",
		})
		return
	}
	if body.CIDRList == "" && body.HeaderSecret == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "scope required: provide cidr_list and/or header_secret " +
				"(an unscoped rule would mute everything)",
		})
		return
	}
	if body.CIDRList != "" {
		if err := validateCIDRs(splitCIDRs(body.CIDRList)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	var expires *time.Time
	if body.ExpiresAt != nil && *body.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, *body.ExpiresAt)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "expires_at must be RFC3339 (e.g. 2026-12-22T00:00:00Z)",
			})
			return
		}
		if !t.After(time.Now().UTC()) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "expires_at must be in the future",
			})
			return
		}
		expires = &t
	}

	rec := &model.SuppressionRule{
		ID:           model.NewID(),
		Label:        label,
		Enabled:      true,
		Mode:         mode,
		CIDRList:     body.CIDRList,
		HeaderSecret: body.HeaderSecret,
		ExpiresAt:    expires,
		CreatedAt:    time.Now().UTC(),
	}
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}
	if err := s.Store.CreateSuppressionRule(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "create failed: " + err.Error()})
		return
	}
	s.reloadSuppressionRules()
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":   true,
		"rule": suppressionView(*rec),
	})
}

// v1ToggleSuppression enables/disables one rule (the list's per-rule switch).
func (s *Server) v1ToggleSuppression(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	// An empty body flips the current state.
	_ = json.NewDecoder(r.Body).Decode(&body)

	rules := s.reloadSuppressionRules()
	var target *model.SuppressionRule
	for i := range rules {
		if rules[i].ID == id {
			target = &rules[i]
			break
		}
	}
	if target == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "rule not found"})
		return
	}
	if body.Enabled != nil {
		target.Enabled = *body.Enabled
	} else {
		target.Enabled = !target.Enabled
	}
	if err := s.Store.UpdateSuppressionRule(target); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "update failed: " + err.Error()})
		return
	}
	s.reloadSuppressionRules()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": suppressionView(*target)})
}

// v1DeleteSuppression removes a rule entirely.
func (s *Server) v1DeleteSuppression(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.Store.DeleteSuppressionRule(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "delete failed: " + err.Error()})
		return
	}
	s.reloadSuppressionRules()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// v1EndSuppression is the one-click "End Suppression Now" kill switch: it
// disables every enabled rule (audit trail preserved — rules remain listed
// as disabled, nothing is deleted).
func (s *Server) v1EndSuppression(w http.ResponseWriter, _ *http.Request) {
	rules := s.reloadSuppressionRules()
	disabled := 0
	for i := range rules {
		if !rules[i].Enabled {
			continue
		}
		rules[i].Enabled = false
		if err := s.Store.UpdateSuppressionRule(&rules[i]); err == nil {
			disabled++
		}
	}
	s.reloadSuppressionRules()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "disabled": disabled, "active": false,
	})
}
