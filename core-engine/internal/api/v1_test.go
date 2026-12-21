package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// v1Fix sets up a fixed ARTEX-style fingerprint and ingests a probe → repeat
// → pivot → recon sequence, returning the resulting actor key.
func v1Fix(t *testing.T, srv *Server) string {
	t.Helper()
	headers := map[string]string{
		"host":          "api.target.example",
		"accept":        "*/*",
		"user-agent":    "python-requests/2.31.0",
		"x-api-version": "2024-11-01",
	}
	order := []string{"host", "accept", "user-agent", "x-api-version"}
	base := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	mk := func(ts time.Time, method, path, query, body string) model.RequestEvent {
		return model.RequestEvent{
			ID: model.NewID(), Timestamp: ts, Source: model.SourceNginx,
			SourceIP: "203.0.113.10", Method: method, Path: path, Query: query,
			StatusCode: 200, UserAgent: "python-requests/2.31.0",
			Headers: headers, HeaderOrder: order, TLSHint: "h2", Body: body,
			Raw: `{"sim":true}`,
		}
	}
	srv.Corr.Ingest(mk(base, "POST", "/v1/chat/completions", "q=hello", ""))
	srv.Corr.Ingest(mk(base.Add(3*time.Second), "POST", "/v1/chat/completions", "q=hello", ""))
	srv.Corr.Ingest(mk(base.Add(6*time.Second), "POST", "/v1/chat/completions", "q={{7*7}}", ""))
	srv.Corr.Ingest(mk(base.Add(7*time.Second), "GET", "/.env", "", ""))

	return correlator.ActorKey(mk(base, "POST", "/v1/chat/completions", "q=hello", ""))
}

// ── KPI stats ─────────────────────────────────────────────────────────────

func TestV1StatsHTMXAndJSON(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	v1Fix(t, srv)

	// HTMX request → HTML fragment.
	req := withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil), cookie)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("Accept", "text/html")
	w := do(req, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	for _, marker := range []string{"Active Actors", "Rotating Proxy Clusters Caught",
		"Honeypot Trapped Sessions", "Canary Alerts"} {
		if !strings.Contains(body, marker) {
			t.Errorf("stats HTML missing %q", marker)
		}
	}

	// JSON mode.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/stats?format=json", nil), cookie), srv.Routes())
	var stats map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatalf("stats not JSON: %v", err)
	}
	for _, key := range []string{"active_actors", "proxy_clusters", "honeypot_trapped", "canary_alerts"} {
		if _, ok := stats[key]; !ok {
			t.Errorf("stats JSON missing %q", key)
		}
	}
	if stats["active_actors"].(float64) != 1 {
		t.Errorf("active_actors = %v, want 1", stats["active_actors"])
	}
}

// ── threat radar + filtering ──────────────────────────────────────────────

func TestV1ActorsFiltering(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	key := v1Fix(t, srv)

	// Unfiltered JSON.
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json", nil), cookie), srv.Routes())
	var rows []correlator.ActorRow
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Key != key {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].TopPath != "/v1/chat/completions" {
		t.Errorf("top path = %q", rows[0].TopPath)
	}

	// IP substring filter matches.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json&q=203.0.113.10", nil), cookie), srv.Routes())
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Errorf("q=IP matched %d rows, want 1", len(rows))
	}

	// Non-matching IP filter drops the row.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json&q=198.51.100.7", nil), cookie), srv.Routes())
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	if len(rows) != 0 {
		t.Errorf("q=non-match returned %d rows, want 0", len(rows))
	}

	// min_score filter.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json&min_score=999", nil), cookie), srv.Routes())
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	if len(rows) != 0 {
		t.Errorf("min_score=999 returned %d rows, want 0", len(rows))
	}

	// status filter.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json&status=blocked", nil), cookie), srv.Routes())
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	if len(rows) != 0 {
		t.Errorf("status=blocked returned %d rows, want 0", len(rows))
	}

	// HTMX mode renders table rows.
	req := withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors", nil), cookie)
	req.Header.Set("HX-Request", "true")
	w = do(req, srv.Routes())
	if !strings.Contains(w.Body.String(), "<tr") {
		t.Error("radar HTML missing rows")
	}
}

// ── forensic detail timeline ──────────────────────────────────────────────

func TestV1ActorDetailTimeline(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	key := v1Fix(t, srv)

	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors/"+key+"?format=json", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var resp struct {
		Detail   correlator.SessionDetail `json:"detail"`
		BundleID string                   `json:"bundle_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}

	d := resp.Detail
	if len(d.Timeline) != 4 {
		t.Fatalf("timeline entries = %d, want 4", len(d.Timeline))
	}
	// Phases: probe → repeat → pivot → recon
	wantPhases := []string{"probe", "repeat", "pivot", "recon"}
	for i, want := range wantPhases {
		if d.Timeline[i].Phase != want {
			t.Errorf("timeline[%d].phase = %q, want %q", i, d.Timeline[i].Phase, want)
		}
	}
	// Latency deltas between requests (ms).
	wantDeltas := []int64{0, 3000, 3000, 1000}
	for i, want := range wantDeltas {
		if d.Timeline[i].DeltaMS != want {
			t.Errorf("timeline[%d].delta_ms = %d, want %d", i, d.Timeline[i].DeltaMS, want)
		}
	}
	if d.TopPath != "/v1/chat/completions" {
		t.Errorf("top_path = %q", d.TopPath)
	}
	// Payload mutation captured for the pivot (SSTI class).
	if len(d.Mutations) != 1 {
		t.Fatalf("mutations = %d, want 1", len(d.Mutations))
	}
	if d.Mutations[0].Route != "/v1/chat/completions" ||
		len(d.Mutations[0].Classes) == 0 || d.Mutations[0].Classes[0] != "ssti" {
		t.Errorf("mutation sample = %+v", d.Mutations[0])
	}

	// HTML mode renders the forensic timeline + mutation diff section.
	req := withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors/"+key, nil), cookie)
	req.Header.Set("HX-Request", "true")
	w = do(req, srv.Routes())
	body := w.Body.String()
	for _, marker := range []string{"Forensic timeline", "probe", "pivot", "Payload mutation diffs", "ssti"} {
		if !strings.Contains(body, marker) {
			t.Errorf("detail HTML missing %q", marker)
		}
	}

	// Unknown actor → 404.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors/nope?format=json", nil), cookie), srv.Routes())
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown actor status = %d, want 404", w.Code)
	}
}

// ── manual action override ────────────────────────────────────────────────

func TestV1ActorActionOverride(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)
	key := v1Fix(t, srv)

	post := func(action string) *httptest.ResponseRecorder {
		body := bytes.NewReader([]byte(`{"action":"` + action + `"}`))
		req := withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/actors/"+key+"/action", body), cookie)
		return do(req, srv.Routes())
	}

	// block
	w := post("block")
	if w.Code != http.StatusOK {
		t.Fatalf("block status = %d body=%s", w.Code, w.Body.String())
	}
	a, ok := st.GetActor(key)
	if !ok || a.Status != model.StatusBlocked {
		t.Errorf("actor status after block = %+v (ok=%v)", a, ok)
	}
	// actor map regenerated with the block entry
	mapResp := do(withCookie(httptest.NewRequest(http.MethodGet, "/exports/miragegate_actors.map", nil), cookie), srv.Routes())
	if !strings.Contains(mapResp.Body.String(), `"block"`) {
		t.Error("actor map does not reflect manual block")
	}

	// honeypot
	w = post("honeypot")
	if w.Code != http.StatusOK {
		t.Fatalf("honeypot status = %d", w.Code)
	}
	a, _ = st.GetActor(key)
	if a.Status != model.StatusHoneypot {
		t.Errorf("actor status after honeypot = %q", a.Status)
	}

	// clear
	w = post("clear")
	if w.Code != http.StatusOK {
		t.Fatalf("clear status = %d", w.Code)
	}
	a, _ = st.GetActor(key)
	if a.Status != model.StatusObserved {
		t.Errorf("actor status after clear = %q", a.Status)
	}

	// unknown action → 400
	w = post("vaporize")
	if w.Code != http.StatusBadRequest {
		t.Errorf("unknown action status = %d, want 400", w.Code)
	}
}

// ── settings panel ────────────────────────────────────────────────────────

func TestV1SettingsRoundTrip(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)

	// Defaults.
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), cookie), srv.Routes())
	var snap map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap["detection_threshold"].(float64) != 75 || snap["action_mode"] != "observe" {
		t.Errorf("defaults = %v", snap)
	}

	// Update everything.
	body := bytes.NewReader([]byte(`{
		"action_mode":"block",
		"detection_threshold":60,
		"webhook_url":"https://soc.example.test/hook",
		"webhook_secret":"topsecret99"
	}`))
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings", body), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("POST settings status = %d body=%s", w.Code, w.Body.String())
	}
	if srv.Corr.Threshold() != 60 {
		t.Errorf("threshold not applied live: %d", srv.Corr.Threshold())
	}
	if string(srv.Engine.Mode()) != "block" {
		t.Errorf("mode not applied live: %v", srv.Engine.Mode())
	}

	// Persisted to SQLite.
	if v, ok := st.GetSetting("detection_threshold"); !ok || v != "60" {
		t.Errorf("persisted threshold = %q,%v", v, ok)
	}
	if v, ok := st.GetSetting("webhook_secret"); !ok || v != "topsecret99" {
		t.Errorf("persisted webhook_secret = %q,%v", v, ok)
	}
	if v, ok := st.GetSetting("webhook_url"); !ok || v != "https://soc.example.test/hook" {
		t.Errorf("persisted webhook_url = %q,%v", v, ok)
	}

	// Secret masked in responses, never in full.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil), cookie), srv.Routes())
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	masked, _ := snap["webhook_secret_masked"].(string)
	if !strings.HasSuffix(masked, "et99") || strings.Contains(masked, "topsecret") {
		t.Errorf("secret masking wrong: %q", masked)
	}
	if strings.Contains(w.Body.String(), "topsecret99") {
		t.Error("full webhook secret leaked in GET response")
	}

	// Empty secret keeps the existing one.
	body = bytes.NewReader([]byte(`{"webhook_secret":""}`))
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings", body), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("empty-secret POST status = %d", w.Code)
	}
	if v, _ := st.GetSetting("webhook_secret"); v != "topsecret99" {
		t.Errorf("empty secret overwrote existing: %q", v)
	}

	// Validation.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(`{"detection_threshold":150}`))), cookie), srv.Routes())
	if w.Code != http.StatusBadRequest {
		t.Errorf("threshold 150 status = %d, want 400", w.Code)
	}
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(`{"action_mode":"vaporize"}`))), cookie), srv.Routes())
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad mode status = %d, want 400", w.Code)
	}

	// Settings page is embedded and served (authenticated, shared navbar,
	// v1.2.0 tabbed layout).
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/settings", nil), cookie), srv.Routes())
	settingsBody := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(settingsBody, "Enterprise Settings") {
		t.Errorf("settings page status = %d", w.Code)
	}
	for _, tab := range []string{"Enforcement &amp; Edge", "Detection &amp; Tuning",
		"SIEM &amp; Notifications", "Security &amp; Maintenance"} {
		if !strings.Contains(settingsBody, tab) {
			t.Errorf("settings page missing tab %q", tab)
		}
	}
}

// ── honeypot telemetry ingestion ──────────────────────────────────────────

func TestV1HoneypotEvents(t *testing.T) {
	srv, _ := newTestServer(t)
	key := v1Fix(t, srv)

	post := func(secret string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/honeypot-events", strings.NewReader(body))
		if secret != "" {
			req.Header.Set("X-Mirage-Secret", secret)
		}
		return do(req, srv.Routes())
	}

	// Missing / wrong secret → 401.
	if w := post("", `{"ip":"203.0.113.10"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("missing secret status = %d, want 401", w.Code)
	}
	if w := post("wrong", `{"ip":"203.0.113.10"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("wrong secret status = %d, want 401", w.Code)
	}

	// Plain telemetry → 202, attached to the existing actor's timeline.
	// (Explicit timestamp keeps ordering deterministic against the fixture.)
	w := post("test-canary-token", `{
		"type":"telemetry","ip":"203.0.113.10","user_agent":"python-requests/2.31.0",
		"method":"POST","path":"/v1/chat/completions","credential_hit":false,
		"timestamp":"2026-12-21T10:00:08Z"}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("telemetry status = %d body=%s", w.Code, w.Body.String())
	}
	detail, ok := srv.Corr.SessionDetail(key)
	if !ok {
		t.Fatal("session gone after telemetry")
	}
	last := detail.Timeline[len(detail.Timeline)-1]
	if last.Phase != correlator.PhaseTrap {
		t.Errorf("telemetry phase = %q, want trap", last.Phase)
	}

	// Canary credential hit → 200 confirmed, score 100.
	w = post("test-canary-token", `{
		"type":"canary","ip":"203.0.113.10","user_agent":"python-requests/2.31.0",
		"method":"POST","path":"/v1/chat/completions","credential_hit":true,
		"detail":"MG-CANARY credential used in body"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("canary status = %d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["confirmed"] != true || resp["score"].(float64) != 100 {
		t.Errorf("canary response = %v", resp)
	}
	if resp["bundle_id"] == "" || resp["bundle_id"] == nil {
		t.Error("canary confirmation missing bundle id")
	}
	if srv.Corr.CanaryAlerts() != 1 {
		t.Errorf("canary alerts = %d, want 1", srv.Corr.CanaryAlerts())
	}
}

// ── settings → immediate map regeneration ─────────────────────────────────

// TestV1SettingsRegenerateMapImmediately verifies that saving ACTION_MODE in
// the settings API immediately re-evaluates already-confirmed actors in
// SQLite and rewrites /exports/miragegate_actors.map — no new traffic needed.
func TestV1SettingsRegenerateMapImmediately(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)
	key := v1Fix(t, srv)

	// Confirm the actor through the honeypot canary (score → 100, confirmed).
	req := httptest.NewRequest(http.MethodPost, "/api/v1/honeypot-events",
		strings.NewReader(`{"ip":"203.0.113.10","user_agent":"python-requests/2.31.0","path":"/x","credential_hit":true}`))
	req.Header.Set("X-Mirage-Secret", "test-canary-token")
	w := do(req, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("canary status = %d", w.Code)
	}

	mapPath := filepath.Join(srv.ExportDir, "miragegate_actors.map")

	// Under observe mode the confirmed actor gets an explicit observe entry.
	readMap := func() string {
		data, err := os.ReadFile(mapPath)
		if err != nil {
			t.Fatalf("read map: %v", err)
		}
		return string(data)
	}
	if !strings.Contains(readMap(), `"`+key+`" "observe"`) {
		t.Error("observe-mode map missing confirmed actor entry")
	}

	// Toggle ACTION_MODE → honeypot. The map must regenerate inside this request.
	body := bytes.NewReader([]byte(`{"action_mode":"honeypot"}`))
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings", body), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("settings POST status = %d body=%s", w.Code, w.Body.String())
	}
	content := readMap()
	if !strings.Contains(content, `"`+key+`" "honeypot"`) {
		t.Errorf("map not regenerated to honeypot immediately:\n%s", content)
	}
	if !strings.Contains(content, `"203.0.113.10" "honeypot"`) {
		t.Error("IP-keyed enforcement map missing honeypot entry")
	}

	// Cold store AND the live correlator session are both synced.
	a, ok := st.GetActor(key)
	if !ok || a.Status != model.StatusHoneypot {
		t.Errorf("stored status = %+v (ok=%v), want honeypotted", a, ok)
	}
	live, ok := srv.Corr.Session(key)
	if !ok || live.Status != model.StatusHoneypot {
		t.Errorf("live session status = %+v (ok=%v), want honeypotted", live, ok)
	}

	// Toggling back to observe updates the map again (and back).
	body = bytes.NewReader([]byte(`{"action_mode":"observe"}`))
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings", body), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("toggle-back status = %d", w.Code)
	}
	if strings.Contains(readMap(), `"honeypot"`) {
		t.Error("map still contains honeypot entries after toggling back to observe")
	}
	a, _ = st.GetActor(key)
	if a.Status != model.StatusObserved {
		t.Errorf("status after toggle-back = %q, want observed", a.Status)
	}

	// Threshold-only changes also trigger regeneration (no error path).
	body = bytes.NewReader([]byte(`{"detection_threshold":30}`))
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings", body), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("threshold POST status = %d", w.Code)
	}
	if _, err := os.Stat(mapPath); err != nil {
		t.Errorf("map missing after threshold change: %v", err)
	}
}

// ── shared navbar parity ──────────────────────────────────────────────────

// TestNavbarIdenticalAcrossPages verifies / and /settings render the exact
// same top navigation (Radar, Settings, Actor map + live indicator); only the
// active-link highlight class may differ.
func TestNavbarIdenticalAcrossPages(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	headerOf := func(path string) string {
		w := do(withCookie(httptest.NewRequest(http.MethodGet, path, nil), cookie), srv.Routes())
		if w.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, w.Code)
		}
		body := w.Body.String()
		i, j := strings.Index(body, "<header"), strings.Index(body, "</header>")
		if i < 0 || j < 0 {
			t.Fatalf("%s: page has no <header>", path)
		}
		return body[i : j+len("</header>")]
	}

	radarHeader := headerOf("/")
	settingsHeader := headerOf("/settings")

	// Every required nav element is present on BOTH pages.
	for _, marker := range []string{
		">MirageGate<",
		">Radar</a>",
		">Settings</a>",
		`href="/exports/miragegate_actors.map"`,
		"live ingestion",
		`>:8080<`,
	} {
		if !strings.Contains(radarHeader, marker) {
			t.Errorf("radar navbar missing %q", marker)
		}
		if !strings.Contains(settingsHeader, marker) {
			t.Errorf("settings navbar missing %q", marker)
		}
	}

	// Structure parity: strip class attributes (the only legitimate difference
	// is the active highlight) — the remaining markup must be byte-identical.
	stripClasses := regexp.MustCompile(` class="[^"]*"`)
	n1 := stripClasses.ReplaceAllString(radarHeader, "")
	n2 := stripClasses.ReplaceAllString(settingsHeader, "")
	if n1 != n2 {
		t.Errorf("navbars differ beyond active-state classes:\n--- /\n%s\n--- /settings\n%s", n1, n2)
	}

	// Active state is correct per page.
	activeCls := `px-3 py-1.5 rounded-lg bg-slate-800/80`
	if !strings.Contains(radarHeader, `href="/" class="`+activeCls) {
		t.Error("Radar link not marked active on /")
	}
	if !strings.Contains(radarHeader, `href="/settings" class="px-3 py-1.5 rounded-lg text-slate-400`) {
		t.Error("Settings link not inactive on /")
	}
	if !strings.Contains(settingsHeader, `href="/settings" class="`+activeCls) {
		t.Error("Settings link not marked active on /settings")
	}
	if !strings.Contains(settingsHeader, `href="/" class="px-3 py-1.5 rounded-lg text-slate-400`) {
		t.Error("Radar link not inactive on /settings")
	}
}

// ── STIX export + bundle download ─────────────────────────────────────────

func TestV1STIXExport(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	key := v1Fix(t, srv)

	req := withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/export/stix/"+key, nil), cookie)
	w := do(req, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("stix status = %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Error("stix export missing attachment disposition")
	}
	var bundle struct {
		Type        string            `json:"type"`
		SpecVersion string            `json:"spec_version"`
		Objects     []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("stix bundle not JSON: %v", err)
	}
	if bundle.Type != "bundle" || bundle.SpecVersion != "2.1" {
		t.Errorf("bundle header = %s/%s", bundle.Type, bundle.SpecVersion)
	}
	raw := string(w.Body.Bytes())
	if !strings.Contains(raw, "ipv4-addr:value = '203.0.113.10'") {
		t.Error("stix pattern missing actor IP")
	}
	if !strings.Contains(raw, `"pattern_type":"stix"`) && !strings.Contains(raw, `"pattern_type": "stix"`) {
		t.Error("stix pattern_type missing")
	}
	if !strings.Contains(raw, "python-requests/2.31.0") {
		t.Error("stix bundle missing observed user-agent")
	}

	// Unknown actor → 404.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/export/stix/nope", nil), cookie), srv.Routes())
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown actor stix status = %d, want 404", w.Code)
	}
}

func TestV1BundleDownload(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	// No bundle before any detection.
	key := v1Fix(t, srv)
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors/"+key+"/bundle", nil), cookie), srv.Routes())
	if w.Code != http.StatusNotFound {
		t.Errorf("bundle before detection status = %d, want 404", w.Code)
	}

	// Canary confirmation seals a bundle → download works.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/honeypot-events",
		strings.NewReader(`{"ip":"203.0.113.10","user_agent":"python-requests/2.31.0","path":"/x","credential_hit":true}`))
	req.Header.Set("X-Mirage-Secret", "test-canary-token")
	do(req, srv.Routes())

	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors/"+key+"/bundle", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("bundle download status = %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Error("bundle download missing attachment disposition")
	}
	var bundle model.EvidenceBundle
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.SHA256 == "" || bundle.ActorKey != key {
		t.Errorf("bundle integrity fields wrong: %+v", bundle)
	}
}
