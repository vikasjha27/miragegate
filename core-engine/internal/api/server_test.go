package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/auth"
	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/store"
	"github.com/miragegate/miragegate/core-engine/internal/web"
)

// testAdminPassword is the bootstrapped admin credential for API tests.
const testAdminPassword = "test-password-123"

func newTestServer(t *testing.T) (*Server, store.StateStore) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.NewSQLite(filepath.Join(dir, "api.db"), 10*time.Minute)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	authMgr := auth.NewManager(st, nil)
	if _, err := authMgr.Bootstrap("admin", testAdminPassword); err != nil {
		t.Fatalf("auth bootstrap: %v", err)
	}

	exportDir := filepath.Join(dir, "exports")
	eng := reactor.NewEngine(reactor.ModeObserve, st,
		filepath.Join(exportDir, "miragegate_actors.map"), "", "", nil)
	corr := correlator.New(st,
		correlator.WithThreshold(75),
		correlator.WithExporter(&correlator.BundleExporter{Dir: filepath.Join(dir, "bundles"), Store: st}),
		correlator.WithOnDetection(eng.Handle),
	)
	return &Server{
		Corr:        corr,
		Store:       st,
		Engine:      eng,
		Auth:        authMgr,
		ExportDir:   exportDir,
		CanaryToken: "test-canary-token",
		WebFS:       web.FS(),
	}, st
}

func do(req *http.Request, r http.Handler) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// loginCookie performs a real login against srv and returns the session
// cookie for authenticated test requests.
func loginCookie(t *testing.T, srv *Server) *http.Cookie {
	t.Helper()
	body := `{"username":"admin","password":"` + testAdminPassword + `"}`
	w := do(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body)), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("test login status = %d body=%s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == auth.SessionCookie {
			return c
		}
	}
	t.Fatal("login did not set a session cookie")
	return nil
}

// withCookie attaches the session cookie to a request.
func withCookie(req *http.Request, c *http.Cookie) *http.Request {
	req.AddCookie(c)
	return req
}

func TestHealthz(t *testing.T) {
	srv, _ := newTestServer(t)
	w := do(httptest.NewRequest(http.MethodGet, "/healthz", nil), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Errorf("body = %s", w.Body.String())
	}
}

func TestIndexServesEmbeddedDashboard(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "MirageGate") || !strings.Contains(body, "htmx") {
		t.Errorf("dashboard missing expected markers (len=%d)", len(body))
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content-type = %q", ct)
	}
}

func TestPartialActorsRendersAfterIngest(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	// Feed one event through the correlator so a session exists.
	srv.Corr.Ingest(model.RequestEvent{
		Timestamp: time.Now().UTC(),
		SourceIP:  "203.0.113.5",
		Method:    "GET",
		Path:      "/.env",
		UserAgent: "curl/8.4.0",
	})

	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/partials/actors", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "<tr") {
		t.Errorf("partial did not render rows: %s", w.Body.String())
	}

	// JSON API agrees.
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/api/actors", nil), cookie), srv.Routes())
	var actors []model.Actor
	if err := json.Unmarshal(w.Body.Bytes(), &actors); err != nil {
		t.Fatalf("api/actors not JSON: %v", err)
	}
	if len(actors) != 1 || actors[0].Score < 15 {
		t.Errorf("api/actors = %+v", actors)
	}
}

func TestCanaryEndpointAuth(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	// No session AND no token → 401 (auth middleware).
	w := do(httptest.NewRequest(http.MethodPost, "/api/internal/canary",
		strings.NewReader(`{"ip":"1.2.3.4"}`)), srv.Routes())
	if w.Code != http.StatusUnauthorized {
		t.Errorf("missing token: status = %d, want 401", w.Code)
	}

	// Session present, wrong canary token → 401 (canary middleware).
	req := withCookie(httptest.NewRequest(http.MethodPost, "/api/internal/canary",
		strings.NewReader(`{"ip":"1.2.3.4","credential_hit":true}`)), cookie)
	req.Header.Set("X-MirageGate-Canary", "wrong")
	w = do(req, srv.Routes())
	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", w.Code)
	}

	// Correct token, no credential hit → 202 (recorded, not confirmed).
	req = withCookie(httptest.NewRequest(http.MethodPost, "/api/internal/canary",
		strings.NewReader(`{"ip":"1.2.3.4","user_agent":"curl/8.4.0","path":"/.env","credential_hit":false}`)), cookie)
	req.Header.Set("X-MirageGate-Canary", "test-canary-token")
	w = do(req, srv.Routes())
	if w.Code != http.StatusAccepted {
		t.Errorf("decoy probe: status = %d, want 202", w.Code)
	}

	// Correct token + credential hit → 200 confirmed with bundle.
	req = withCookie(httptest.NewRequest(http.MethodPost, "/api/internal/canary",
		strings.NewReader(`{"ip":"1.2.3.4","user_agent":"curl/8.4.0","path":"/.env","credential_hit":true,"detail":"canary credential used"}`)), cookie)
	req.Header.Set("X-MirageGate-Canary", "test-canary-token")
	w = do(req, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("canary hit: status = %d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["confirmed"] != true {
		t.Errorf("response = %v", resp)
	}
	if score, _ := resp["score"].(float64); score != 100 {
		t.Errorf("score = %v, want 100", resp["score"])
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)

	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/settings", nil), cookie), srv.Routes())
	var s map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s["detection_threshold"].(float64) != 75 {
		t.Errorf("default threshold = %v", s["detection_threshold"])
	}

	body := bytes.NewReader([]byte(`{"detection_threshold":60,"reactor_mode":"block"}`))
	req := withCookie(httptest.NewRequest(http.MethodPut, "/api/settings", body), cookie)
	w = do(req, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("PUT settings status = %d", w.Code)
	}
	if srv.Corr.Threshold() != 60 {
		t.Errorf("threshold not applied: %d", srv.Corr.Threshold())
	}
	if srv.Engine.Mode() != reactor.ModeBlock {
		t.Errorf("reactor mode not applied: %v", srv.Engine.Mode())
	}

	// Out-of-range threshold rejected.
	req = withCookie(httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"detection_threshold":150}`))), cookie)
	w = do(req, srv.Routes())
	if w.Code != http.StatusBadRequest {
		t.Errorf("out-of-range threshold: status = %d, want 400", w.Code)
	}
}

func TestActorMapServedFromExportDir(t *testing.T) {
	srv, _ := newTestServer(t)
	// Not generated yet → 404.
	cookie := loginCookie(t, srv)
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/exports/miragegate_actors.map", nil), cookie), srv.Routes())
	if w.Code != http.StatusNotFound {
		t.Errorf("missing map: status = %d", w.Code)
	}
	// Generate it via the reactor, then serve.
	if err := srv.Store.UpsertActor(&model.Actor{Key: "k1", Status: model.StatusBlocked, Score: 90}); err != nil {
		t.Fatal(err)
	}
	srv.Engine.Handle(model.Detection{ActorKey: "k1", Score: 90})
	w = do(withCookie(httptest.NewRequest(http.MethodGet, "/exports/miragegate_actors.map", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("map status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "map $http_x_miragegate_actor") {
		t.Error("served file is not an actor map")
	}
}
