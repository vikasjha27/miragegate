package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── v1.3.0 suppression endpoints ─────────────────────────────────────────

func suppRequest(t *testing.T, method, path, body string, cookie *http.Cookie, srv *Server) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return do(withCookie(req, cookie), srv.Routes())
}

func TestSuppressionCreateValidation(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	cases := []struct {
		name string
		body string
	}{
		{"no scope", `{"label":"x","cidr_list":"","header_secret":""}`},
		{"bad cidr", `{"label":"x","cidr_list":"not-an-ip"}`},
		{"bad mode", `{"label":"x","cidr_list":"203.0.113.0/24","mode":"yolo"}`},
		{"past expiry", `{"label":"x","cidr_list":"203.0.113.0/24","expires_at":"2020-01-01T00:00:00Z"}`},
		{"bad expiry format", `{"label":"x","cidr_list":"203.0.113.0/24","expires_at":"tomorrow"}`},
	}
	for _, tc := range cases {
		w := suppRequest(t, http.MethodPost, "/api/v1/suppression/rules", tc.body, cookie, srv)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body=%s)", tc.name, w.Code, w.Body.String())
		}
	}

	// Valid: CIDR scope only.
	w := suppRequest(t, http.MethodPost, "/api/v1/suppression/rules",
		`{"label":"Q1 Drill","mode":"mute_alerts","cidr_list":"203.0.113.0/24"}`, cookie, srv)
	if w.Code != http.StatusCreated {
		t.Fatalf("valid create status = %d body=%s", w.Code, w.Body.String())
	}

	// Valid: header-secret-only scope.
	w = suppRequest(t, http.MethodPost, "/api/v1/suppression/rules",
		`{"label":"rotating","mode":"bypass_all","header_secret":"drill-secret"}`, cookie, srv)
	if w.Code != http.StatusCreated {
		t.Fatalf("header-secret create status = %d body=%s", w.Code, w.Body.String())
	}
}

func TestSuppressionSecretMaskedInResponses(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	w := suppRequest(t, http.MethodPost, "/api/v1/suppression/rules",
		`{"label":"masked","mode":"mute_alerts","header_secret":"super-secret-value-9999"}`,
		cookie, srv)
	if w.Code != http.StatusCreated {
		t.Fatalf("create status = %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "super-secret-value-9999") {
		t.Error("create response leaked the header secret in full")
	}
	if !strings.Contains(w.Body.String(), "9999") {
		t.Errorf("create response should show the masked tail: %s", w.Body.String())
	}

	// Listing never discloses the secret either.
	w = suppRequest(t, http.MethodGet, "/api/v1/suppression", "", cookie, srv)
	if strings.Contains(w.Body.String(), "super-secret-value-9999") {
		t.Error("list response leaked the header secret in full")
	}
	var doc struct {
		Rules  []map[string]any `json:"rules"`
		Active bool             `json:"active"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 1 || doc.Active != true {
		t.Errorf("list = %+v", doc)
	}
	if cfg, _ := doc.Rules[0]["header_secret_configured"].(bool); !cfg {
		t.Errorf("header_secret_configured = %v", doc.Rules[0]["header_secret_configured"])
	}
}

func TestSuppressionToggleEndDeleteLifecycle(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	w := suppRequest(t, http.MethodPost, "/api/v1/suppression/rules",
		`{"label":"lifecycle","mode":"mute_alerts","cidr_list":"198.51.100.0/24"}`, cookie, srv)
	var created struct {
		Rule struct {
			ID string `json:"id"`
		} `json:"rule"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := created.Rule.ID
	if id == "" {
		t.Fatalf("no rule id in response: %s", w.Body.String())
	}

	// Toggle off → inactive.
	w = suppRequest(t, http.MethodPost, "/api/v1/suppression/rules/"+id+"/toggle", ``, cookie, srv)
	if w.Code != http.StatusOK {
		t.Fatalf("toggle status = %d body=%s", w.Code, w.Body.String())
	}
	w = suppRequest(t, http.MethodGet, "/api/v1/suppression", "", cookie, srv)
	var doc struct {
		Rules  []map[string]any `json:"rules"`
		Active bool             `json:"active"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &doc)
	if doc.Active {
		t.Error("rule disabled via toggle must be inactive")
	}
	if enabled, _ := doc.Rules[0]["enabled"].(bool); enabled {
		t.Error("toggle did not disable the rule")
	}

	// Toggle back on, then End Suppression Now disables it again.
	suppRequest(t, http.MethodPost, "/api/v1/suppression/rules/"+id+"/toggle", ``, cookie, srv)
	w = suppRequest(t, http.MethodPost, "/api/v1/suppression/end", "", cookie, srv)
	if w.Code != http.StatusOK {
		t.Fatalf("end status = %d", w.Code)
	}
	var endDoc struct {
		Disabled int  `json:"disabled"`
		Active   bool `json:"active"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &endDoc)
	if endDoc.Disabled != 1 || endDoc.Active {
		t.Errorf("end response = %+v", endDoc)
	}

	// Unknown toggle → 404.
	w = suppRequest(t, http.MethodPost, "/api/v1/suppression/rules/nope/toggle", ``, cookie, srv)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown toggle status = %d", w.Code)
	}

	// Delete removes the rule entirely.
	w = suppRequest(t, http.MethodDelete, "/api/v1/suppression/rules/"+id, "", cookie, srv)
	if w.Code != http.StatusOK {
		t.Fatalf("delete status = %d", w.Code)
	}
	w = suppRequest(t, http.MethodGet, "/api/v1/suppression", "", cookie, srv)
	_ = json.Unmarshal(w.Body.Bytes(), &doc)
	if len(doc.Rules) != 0 {
		t.Errorf("rules after delete = %+v", doc.Rules)
	}
}

// TestSuppressionAppliesToCorrelator proves the API-minted rule reaches the
// correlator snapshot: events from the drill CIDR get marked suppressed.
func TestSuppressionAppliesToCorrelator(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	w := suppRequest(t, http.MethodPost, "/api/v1/suppression/rules",
		`{"label":"E2E Drill","mode":"mute_alerts","cidr_list":"203.0.113.0/24","expires_at":"`+future+`"}`,
		cookie, srv)
	if w.Code != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", w.Code, w.Body.String())
	}

	base := time.Now().UTC()
	e := model.RequestEvent{
		ID: model.NewID(), Timestamp: base, Source: model.SourceNginx,
		SourceIP: "203.0.113.10", Method: "GET", Path: "/.env", StatusCode: 200,
		UserAgent:   "python-requests/2.31.0",
		Headers:     map[string]string{"host": "t.example"},
		HeaderOrder: []string{"host"}, TLSHint: "h2",
	}
	srv.Corr.Ingest(e)

	sessions := srv.Corr.ListSessions()
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d", len(sessions))
	}
	if !sessions[0].Suppressed || sessions[0].SuppressionLabel != "E2E Drill" {
		t.Errorf("API-created rule did not reach the correlator: %+v", sessions[0])
	}
}

func TestSettingsWeightStealthRoundTrip(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)

	payload := `{"weight_cadence":25,"weight_mutation":30,"weight_velocity":20,"weight_recon":15,"weight_stealth":42}`
	w := suppRequest(t, http.MethodPost, "/api/v1/settings", payload, cookie, srv)
	if w.Code != http.StatusOK {
		t.Fatalf("settings POST status = %d body=%s", w.Code, w.Body.String())
	}
	var snap map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if snap["weight_stealth"].(float64) != 42 {
		t.Errorf("snapshot weight_stealth = %v", snap["weight_stealth"])
	}
	if v, _ := st.GetSetting("weight_stealth"); v != "42" {
		t.Errorf("persisted weight_stealth = %q", v)
	}
	if tuning := srv.Corr.ScorerTuning(); tuning.StealthPoints != 42 {
		t.Errorf("scorer tuning stealth = %d, want 42", tuning.StealthPoints)
	}

	// Out-of-range rejected.
	w = suppRequest(t, http.MethodPost, "/api/v1/settings", `{"weight_stealth":150}`, cookie, srv)
	if w.Code != http.StatusBadRequest {
		t.Errorf("weight_stealth=150 status = %d, want 400", w.Code)
	}

	// Snapshot includes the key even before any write (default).
	srv2, _ := newTestServer(t)
	cookie2 := loginCookie(t, srv2)
	w = suppRequest(t, http.MethodGet, "/api/v1/settings", "", cookie2, srv2)
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if snap["weight_stealth"].(float64) != 15 {
		t.Errorf("default weight_stealth = %v, want 15", snap["weight_stealth"])
	}
}
