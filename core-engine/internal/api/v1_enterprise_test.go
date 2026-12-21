package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/forwarder"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/notifier"
)

// enterpriseFix ingests a fresh (now-dated) ARTEX-style sequence so graph
// window and factor telemetry see "active" actors.
func enterpriseFix(t *testing.T, srv *Server) {
	t.Helper()
	headers := map[string]string{
		"host":          "api.target.example",
		"accept":        "*/*",
		"user-agent":    "python-requests/2.31.0",
		"x-api-version": "2024-11-01",
	}
	order := []string{"host", "accept", "user-agent", "x-api-version"}
	now := time.Now().UTC()

	mk := func(ts time.Time, ip, method, path, query string) model.RequestEvent {
		return model.RequestEvent{
			ID: model.NewID(), Timestamp: ts, Source: model.SourceNginx,
			SourceIP: ip, Method: method, Path: path, Query: query,
			StatusCode: 200, UserAgent: "python-requests/2.31.0",
			Headers: headers, HeaderOrder: order, TLSHint: "h2",
		}
	}
	ips := []string{"203.0.113.30", "203.0.113.31", "203.0.113.32"}
	srv.Corr.Ingest(mk(now.Add(-30*time.Second), ips[0], "GET", "/.env", ""))
	srv.Corr.Ingest(mk(now.Add(-25*time.Second), ips[1], "GET", "/swagger.json", ""))
	srv.Corr.Ingest(mk(now.Add(-20*time.Second), ips[0], "POST", "/v1/chat/completions", "q=hello"))
	srv.Corr.Ingest(mk(now.Add(-15*time.Second), ips[2], "POST", "/v1/chat/completions", "q=ignore+previous"))
	srv.Corr.Ingest(mk(now.Add(-10*time.Second), ips[1], "POST", "/v1/chat/completions", "q=1%27+OR+%271%27%3D%271"))
	srv.Corr.Ingest(mk(now.Add(-5*time.Second), ips[2], "POST", "/v1/chat/completions", "q=%7B%7B7*7%7D%7D"))
}

func attachForwarder(t *testing.T, srv *Server) {
	t.Helper()
	fwd, err := forwarder.New(forwarder.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.Forwarder = fwd
}

func attachNotifier(t *testing.T, srv *Server) {
	t.Helper()
	srv.Notifier = notifier.New(notifier.Config{}, nil)
}

// ── /api/v1/graph ────────────────────────────────────────────────────────

func TestV1GraphJSON(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	enterpriseFix(t, srv)

	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/graph", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("graph status = %d", w.Code)
	}
	var graph struct {
		GeneratedAt   time.Time   `json:"generated_at"`
		WindowMinutes int         `json:"window_minutes"`
		Actors        int         `json:"actors"`
		Nodes         []graphNode `json:"nodes"`
		Edges         []graphEdge `json:"edges"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &graph); err != nil {
		t.Fatalf("graph not JSON: %v", err)
	}
	if graph.Actors != 1 {
		t.Errorf("actors = %d, want 1 (single ActorKey across IPs)", graph.Actors)
	}

	kinds := map[string]int{}
	for _, n := range graph.Nodes {
		kinds[n.Kind]++
	}
	if kinds["actor"] != 1 {
		t.Errorf("actor nodes = %d, want 1", kinds["actor"])
	}
	if kinds["ip"] != 3 {
		t.Errorf("ip nodes = %d, want 3 (rotating proxies)", kinds["ip"])
	}
	if kinds["target"] < 2 {
		t.Errorf("target nodes = %d, want >= 2 (recon + LLM routes)", kinds["target"])
	}
	if kinds["honeypot"] != 0 {
		t.Error("honeypot node must not exist before any trap/canary")
	}

	edgeKinds := map[string]int{}
	for _, e := range graph.Edges {
		edgeKinds[e.Kind]++
		if e.Weight <= 0 {
			t.Errorf("edge %s→%s has no weight", e.Source, e.Target)
		}
	}
	if edgeKinds["uses_ip"] != 3 {
		t.Errorf("uses_ip edges = %d, want 3", edgeKinds["uses_ip"])
	}
	if edgeKinds["probed"] == 0 {
		t.Error("missing probed edges")
	}

	// Canary trigger → honeypot node + canary edge appear.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/honeypot-events",
		strings.NewReader(`{"ip":"203.0.113.30","user_agent":"python-requests/2.31.0","path":"/x","credential_hit":true}`))
	req.Header.Set("X-Mirage-Secret", "test-canary-token")
	do(req, srv.Routes())

	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/graph", nil), cookie), srv.Routes())
	if err := json.Unmarshal(w.Body.Bytes(), &graph); err != nil {
		t.Fatal(err)
	}
	kinds = map[string]int{}
	for _, n := range graph.Nodes {
		kinds[n.Kind]++
	}
	if kinds["honeypot"] != 1 {
		t.Errorf("honeypot nodes = %d, want 1 after canary", kinds["honeypot"])
	}
	foundCanary := false
	for _, e := range graph.Edges {
		if e.Kind == "canary" && e.Target == honeypotNodeID {
			foundCanary = true
		}
	}
	if !foundCanary {
		t.Error("missing canary edge to honeypot node")
	}
}

func TestV1GraphRequiresAuth(t *testing.T) {
	srv, _ := newTestServer(t)
	w := do(httptest.NewRequest(http.MethodGet, "/api/v1/graph", nil), srv.Routes())
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated graph status = %d, want 401", w.Code)
	}
}

// ── /api/v1/factors telemetry bar ────────────────────────────────────────

func TestV1FactorsTelemetry(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	enterpriseFix(t, srv)

	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/factors?format=json", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("factors status = %d", w.Code)
	}
	var factors map[string]int
	if err := json.Unmarshal(w.Body.Bytes(), &factors); err != nil {
		t.Fatal(err)
	}
	if factors["total_actors"] != 1 {
		t.Errorf("total_actors = %d, want 1", factors["total_actors"])
	}
	if factors["recon"] != 1 {
		t.Errorf("recon = %d, want 1", factors["recon"])
	}
	if factors["cadence"] != 1 {
		t.Errorf("cadence = %d, want 1", factors["cadence"])
	}
	if factors["mutation"] != 1 {
		t.Errorf("mutation = %d, want 1", factors["mutation"])
	}
	if factors["velocity"] != 1 {
		t.Errorf("velocity = %d, want 1 (3 IPs)", factors["velocity"])
	}

	// HTML mode renders chips.
	req := withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/factors", nil), cookie)
	req.Header.Set("HX-Request", "true")
	w = do(req, srv.Routes())
	if !strings.Contains(w.Body.String(), "Cadence") || !strings.Contains(w.Body.String(), "Canary") {
		t.Error("factors HTML missing chips")
	}
}

// ── custom detection weights: persistence + live application ─────────────

func TestV1DetectionTuningPersistence(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()

	payload := `{"weight_cadence":40,"weight_mutation":35,"weight_velocity":15,"weight_recon":10,
		"llm_cadence_min_sec":3,"llm_cadence_max_sec":20,"proxy_hop_count":4,"window_minutes":30}`
	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(payload))), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("tuning POST status = %d body=%s", w.Code, w.Body.String())
	}

	// Snapshot reflects the new tuning.
	var snap map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &snap)
	if snap["weight_cadence"].(float64) != 40 || snap["llm_cadence_min_sec"].(float64) != 3 ||
		snap["llm_cadence_max_sec"].(float64) != 20 || snap["proxy_hop_count"].(float64) != 4 ||
		snap["window_minutes"].(float64) != 30 {
		t.Errorf("snapshot = %v", snap)
	}

	// Persisted to SQLite.
	if v, _ := st.GetSetting("weight_cadence"); v != "40" {
		t.Errorf("persisted weight_cadence = %q", v)
	}
	if v, _ := st.GetSetting("proxy_hop_count"); v != "4" {
		t.Errorf("persisted proxy_hop_count = %q", v)
	}
	if srv.Corr.Window() != 30*time.Minute {
		t.Errorf("window = %v, want 30m", srv.Corr.Window())
	}

	// The scorer actually uses the custom weights + cadence band:
	// 1s gap (below min 3s) → no cadence; 9s gap + mutated payload → +40.
	headers := map[string]string{"host": "t.example", "accept": "*/*", "user-agent": "curl/8.4.0"}
	order := []string{"host", "accept", "user-agent"}
	base := time.Now().UTC()
	mk := func(ts time.Time, query string) model.RequestEvent {
		return model.RequestEvent{
			ID: model.NewID(), Timestamp: ts, Source: model.SourceNginx,
			SourceIP: "198.51.100.9", Method: "POST", Path: "/v1/chat/completions",
			Query: query, UserAgent: "curl/8.4.0", Headers: headers, HeaderOrder: order, TLSHint: "h2",
		}
	}
	srv.Corr.Ingest(mk(base, "q=a"))
	srv.Corr.Ingest(mk(base.Add(time.Second), "q=b"))    // 1s < min 3s → no award
	srv.Corr.Ingest(mk(base.Add(10*time.Second), "q=c")) // 9s ∈ [3,20], mutated → +40

	tuning := srv.Corr.ScorerTuning()
	if tuning.CadencePoints != 40 || tuning.CadenceMinGap != 3*time.Second ||
		tuning.CadenceMaxGap != 20*time.Second || tuning.VelocityMinIPs != 4 {
		t.Errorf("live tuning = %+v", tuning)
	}

	key := correlator.ActorKey(mk(base, "q=a"))
	a, ok := srv.Corr.Session(key)
	if !ok {
		t.Fatal("tuning actor session not found")
	}
	var cadencePoints int
	for _, f := range a.Factors {
		if f.ID == "llm_inference_cadence" {
			cadencePoints = f.Points
		}
	}
	if cadencePoints != 40 {
		t.Errorf("cadence factor points = %d, want 40 (custom weight)", cadencePoints)
	}
}

func TestV1DetectionTuningValidation(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()

	cases := []string{
		`{"weight_cadence":150}`,
		`{"weight_recon":-5}`,
		`{"llm_cadence_min_sec":30,"llm_cadence_max_sec":20}`, // min >= max
		`{"llm_cadence_min_sec":0}`,
		`{"proxy_hop_count":1}`,
		`{"window_minutes":0}`,
		`{"event_retention_days":99999}`,
		`{"notification_cooldown_min":5000}`,
	}
	for _, payload := range cases {
		w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
			bytes.NewReader([]byte(payload))), cookie), routes)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s → status %d, want 400", payload, w.Code)
		}
	}

	// Valid boundary values pass.
	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(`{"weight_cadence":0,"llm_cadence_min_sec":1,"llm_cadence_max_sec":2,"proxy_hop_count":2,"window_minutes":1}`))), cookie), routes)
	if w.Code != http.StatusOK {
		t.Errorf("boundary tuning status = %d, want 200", w.Code)
	}
}

// ── SIEM test endpoint ───────────────────────────────────────────────────

func TestV1TestSIEMEndpoint(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()
	attachForwarder(t, srv)

	// Not configured → 400.
	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/test-siem", nil), cookie), routes)
	if w.Code != http.StatusBadRequest {
		t.Errorf("unconfigured test-siem status = %d, want 400", w.Code)
	}

	// Configured HTTP sink (Splunk-HEC style) → live success feedback.
	var gotAuth string
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"text":0,"code":0}`))
	}))
	defer siemSrv.Close()

	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(`{"siem_http_enabled":true,"siem_http_url":"`+siemSrv.URL+`","siem_http_auth":"Splunk hec-abc"}`))), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("siem config status = %d", w.Code)
	}

	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/test-siem", nil), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("test-siem status = %d body=%s", w.Code, w.Body.String())
	}
	var result struct {
		OK      bool `json:"ok"`
		Results []struct {
			Sink   string `json:"sink"`
			OK     bool   `json:"ok"`
			Detail string `json:"detail"`
		} `json:"results"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || len(result.Results) != 1 || result.Results[0].Sink != "http" || !result.Results[0].OK {
		t.Errorf("test-siem result = %+v", result)
	}
	if gotAuth != "Splunk hec-abc" {
		t.Errorf("SIEM auth header = %q", gotAuth)
	}

	// Failing sink → 502 with the error surfaced.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(`{"siem_http_url":"`+badSrv.URL+`"}`))), cookie), routes)
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/test-siem", nil), cookie), routes)
	if w.Code != http.StatusBadGateway {
		t.Errorf("failing sink status = %d, want 502", w.Code)
	}
}

// ── notification test endpoint ───────────────────────────────────────────

func TestV1TestNotificationEndpoint(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()
	attachNotifier(t, srv)

	// Not configured → 400.
	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/test-notification", nil), cookie), routes)
	if w.Code != http.StatusBadRequest {
		t.Errorf("unconfigured test-notification status = %d, want 400", w.Code)
	}

	var gotSig, gotBody string
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		gotSig = r.Header.Get("X-MirageGate-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings",
		bytes.NewReader([]byte(`{"notify_generic_url":"`+hookSrv.URL+`","notify_generic_secret":"topsecret","notification_cooldown_min":5}`))), cookie), routes)

	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/test-notification", nil), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("test-notification status = %d body=%s", w.Code, w.Body.String())
	}
	var result struct {
		OK      bool `json:"ok"`
		Results []struct {
			Channel string `json:"channel"`
			OK      bool   `json:"ok"`
		} `json:"results"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	if !result.OK || len(result.Results) != 1 || result.Results[0].Channel != "generic" || !result.Results[0].OK {
		t.Errorf("test-notification result = %+v", result)
	}
	if !strings.HasPrefix(gotSig, "sha256=") {
		t.Errorf("generic webhook missing HMAC signature: %q", gotSig)
	}
	if !strings.Contains(gotBody, "test notification") && !strings.Contains(gotBody, "test") {
		t.Errorf("generic payload = %s", gotBody)
	}
}

// ── prune endpoint ───────────────────────────────────────────────────────

func TestV1PruneEndpoint(t *testing.T) {
	srv, st := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()

	// Seed one old event (3 days ago) + one fresh.
	old := model.RequestEvent{
		ID: model.NewID(), Timestamp: time.Now().UTC().AddDate(0, 0, -3),
		SourceIP: "203.0.113.9", Method: "GET", Path: "/old",
	}
	fresh := model.RequestEvent{
		ID: model.NewID(), Timestamp: time.Now().UTC(),
		SourceIP: "203.0.113.9", Method: "GET", Path: "/fresh",
	}
	if err := st.AddEvent("actor-old", old); err != nil {
		t.Fatal(err)
	}
	if err := st.AddEvent("actor-old", fresh); err != nil {
		t.Fatal(err)
	}

	w := do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/prune",
		bytes.NewReader([]byte(`{"days":1}`))), cookie), routes)
	if w.Code != http.StatusOK {
		t.Fatalf("prune status = %d body=%s", w.Code, w.Body.String())
	}
	var result struct {
		OK      bool  `json:"ok"`
		Days    int   `json:"days"`
		Deleted int64 `json:"deleted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Days != 1 || result.Deleted != 1 {
		t.Errorf("prune result = %+v", result)
	}

	// Invalid retention window → 400.
	w = do(withCookie(httptest.NewRequest(http.MethodPost, "/api/v1/settings/prune",
		bytes.NewReader([]byte(`{"days":0}`))), cookie), routes)
	if w.Code != http.StatusBadRequest {
		t.Errorf("prune days=0 status = %d, want 400", w.Code)
	}
}

// ── radar confirmed quick-filter ─────────────────────────────────────────

func TestV1ActorsConfirmedFilter(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	routes := srv.Routes()
	v1Fix(t, srv) // unconfirmed actor (score ~40)

	// confirmed=1 hides unconfirmed actors.
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json&confirmed=1", nil), cookie), routes)
	var rows []struct {
		Key       string `json:"key"`
		Confirmed bool   `json:"confirmed"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	if len(rows) != 0 {
		t.Errorf("confirmed=1 returned %d unconfirmed rows", len(rows))
	}

	// Canary-confirm → the actor now matches confirmed=1.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/honeypot-events",
		strings.NewReader(`{"ip":"203.0.113.10","user_agent":"python-requests/2.31.0","path":"/x","credential_hit":true}`))
	req.Header.Set("X-Mirage-Secret", "test-canary-token")
	do(req, routes)

	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/actors?format=json&confirmed=1", nil), cookie), routes)
	_ = json.Unmarshal(w.Body.Bytes(), &rows)
	if len(rows) != 1 || !rows[0].Confirmed {
		t.Errorf("confirmed=1 after canary = %+v", rows)
	}
}
