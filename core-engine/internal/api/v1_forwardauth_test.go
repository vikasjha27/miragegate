package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── v1.4.0 /api/v1/forward-auth (Traefik / Nginx auth_request / Envoy) ───

const testSecret = "test-canary-token" // matches newTestServer's CanaryToken

func forwardAuthReq(t *testing.T, ip, actorKey string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/forward-auth", nil)
	r.Header.Set("X-Mirage-Secret", testSecret)
	if ip != "" {
		r.Header.Set("X-Forwarded-For", ip)
	}
	if actorKey != "" {
		r.Header.Set("X-MirageGate-Actor", actorKey)
	}
	return r
}

func TestForwardAuthRequiresSecret(t *testing.T) {
	srv, _ := newTestServer(t)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/forward-auth", nil)
	w := do(r, srv.Routes())
	if w.Code != http.StatusUnauthorized {
		t.Errorf("missing secret: status = %d, want 401", w.Code)
	}

	r.Header.Set("X-Mirage-Secret", "wrong")
	w = do(r, srv.Routes())
	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong secret: status = %d, want 401", w.Code)
	}
}

func TestForwardAuthAllowVerdict(t *testing.T) {
	srv, _ := newTestServer(t)
	w := do(forwardAuthReq(t, "192.0.2.77", ""), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("clean IP status = %d, want 200", w.Code)
	}
	if got := w.Header().Get("X-MirageGate-Action"); got != "allow" {
		t.Errorf("action header = %q, want allow", got)
	}
	if got := w.Header().Get("X-MirageGate-Actor"); got != "" {
		t.Errorf("allow verdict must not carry an actor header, got %q", got)
	}
}

func TestForwardAuthBlockVerdict(t *testing.T) {
	srv, st := newTestServer(t)
	now := time.Now().UTC()
	if err := st.UpsertActor(&model.Actor{
		Key: "fa-blocked", FirstSeen: now, LastSeen: now, Score: 95,
		Status: model.StatusBlocked, IPs: []string{"203.0.113.40"},
	}); err != nil {
		t.Fatal(err)
	}
	srv.Engine.PrimeEnforcement()

	w := do(forwardAuthReq(t, "203.0.113.40", ""), srv.Routes())
	if w.Code != http.StatusForbidden {
		t.Fatalf("blocked IP status = %d, want 403", w.Code)
	}
	if got := w.Header().Get("X-MirageGate-Action"); got != "block" {
		t.Errorf("action header = %q, want block", got)
	}
	if got := w.Header().Get("X-MirageGate-Actor"); got != "fa-blocked" {
		t.Errorf("actor header = %q, want fa-blocked", got)
	}
}

func TestForwardAuthHoneypotVerdictAndStatus(t *testing.T) {
	srv, st := newTestServer(t)
	now := time.Now().UTC()
	if err := st.UpsertActor(&model.Actor{
		Key: "fa-honeypot", FirstSeen: now, LastSeen: now, Score: 100,
		Status: model.StatusHoneypot, IPs: []string{"198.51.100.40"}, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	srv.Engine.PrimeEnforcement()

	// Default: 200 OK + divert headers.
	w := do(forwardAuthReq(t, "198.51.100.40", ""), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("honeypot status = %d, want 200", w.Code)
	}
	if got := w.Header().Get("X-MirageGate-Action"); got != "honeypot" {
		t.Errorf("action header = %q, want honeypot", got)
	}
	if got := w.Header().Get("X-MirageGate-Actor"); got != "fa-honeypot" {
		t.Errorf("actor header = %q, want fa-honeypot", got)
	}

	// Configurable 418 divert status.
	srv.HoneypotAuthStatus = 418
	w = do(forwardAuthReq(t, "", "fa-honeypot"), srv.Routes())
	if w.Code != 418 {
		t.Errorf("configured honeypot status = %d, want 418", w.Code)
	}
	if got := w.Header().Get("X-MirageGate-Action"); got != "honeypot" {
		t.Errorf("action header = %q, want honeypot", got)
	}
}

func TestForwardAuthIPExtraction(t *testing.T) {
	srv, st := newTestServer(t)
	now := time.Now().UTC()
	if err := st.UpsertActor(&model.Actor{
		Key: "fa-ip", FirstSeen: now, LastSeen: now, Score: 90,
		Status: model.StatusBlocked, IPs: []string{"203.0.113.55"},
	}); err != nil {
		t.Fatal(err)
	}
	srv.Engine.PrimeEnforcement()

	// X-Forwarded-For chain: the FIRST token is the client.
	r := forwardAuthReq(t, "", "")
	r.Header.Set("X-Forwarded-For", "203.0.113.55, 10.0.0.1, 172.16.0.9")
	if w := do(r, srv.Routes()); w.Code != http.StatusForbidden {
		t.Errorf("XFF first-token: status = %d, want 403", w.Code)
	}

	// X-Real-IP fallback.
	r = httptest.NewRequest(http.MethodPost, "/api/v1/forward-auth", nil)
	r.Header.Set("X-Mirage-Secret", testSecret)
	r.Header.Set("X-Real-IP", "203.0.113.55")
	if w := do(r, srv.Routes()); w.Code != http.StatusForbidden {
		t.Errorf("X-Real-IP fallback: status = %d, want 403", w.Code)
	}

	// ANY verb is accepted (auth_request mirrors the original method).
	r = httptest.NewRequest(http.MethodPost, "/api/v1/forward-auth", nil)
	r.Header.Set("X-Mirage-Secret", testSecret)
	r.Header.Set("X-Forwarded-For", "203.0.113.55")
	if w := do(r, srv.Routes()); w.Code != http.StatusForbidden {
		t.Errorf("POST subrequest: status = %d, want 403", w.Code)
	}
}
