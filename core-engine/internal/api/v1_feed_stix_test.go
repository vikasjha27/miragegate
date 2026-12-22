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

// ── v1.4.0 /api/v1/feeds/stix live threat feed ───────────────────────────

func TestFeedSTIXRequiresAuth(t *testing.T) {
	srv, _ := newTestServer(t)
	w := do(httptest.NewRequest(http.MethodGet, "/api/v1/feeds/stix", nil), srv.Routes())
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated feed status = %d, want 401", w.Code)
	}
}

func TestFeedSTIXAggregatesConfirmedActors(t *testing.T) {
	srv, st := newTestServer(t)
	now := time.Now().UTC()

	// Confirmed actor inside the 24h window → included.
	if err := st.UpsertActor(&model.Actor{
		Key: "feed-confirmed", FirstSeen: now.Add(-2 * time.Hour), LastSeen: now.Add(-time.Minute),
		Score: 100, Status: model.StatusBlocked,
		IPs: []string{"203.0.113.60", "203.0.113.61"}, Confirmed: true, EventCount: 42,
	}); err != nil {
		t.Fatal(err)
	}
	// Confirmed but stale (> 24h) → excluded.
	if err := st.UpsertActor(&model.Actor{
		Key: "feed-stale", FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-48 * time.Hour),
		Score: 90, Status: model.StatusBlocked,
		IPs: []string{"198.51.100.60"}, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Unconfirmed noisy actor → excluded.
	if err := st.UpsertActor(&model.Actor{
		Key: "feed-unconfirmed", FirstSeen: now, LastSeen: now,
		Score: 60, Status: model.StatusObserved,
		IPs: []string{"192.0.2.60"},
	}); err != nil {
		t.Fatal(err)
	}

	// Bearer API key auth (the documented TIP polling credential).
	plaintext, _, err := srv.Auth.CreateAPIKey("tip-poller")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/feeds/stix", nil)
	r.Header.Set("Authorization", "Bearer "+plaintext)
	w := do(r, srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("feed status = %d body=%s", w.Code, w.Body.String())
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	var bundle struct {
		Type        string `json:"type"`
		SpecVersion string `json:"spec_version"`
		Objects     []struct {
			Type        string   `json:"type"`
			ID          string   `json:"id"`
			Value       string   `json:"value"`
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Pattern     string   `json:"pattern"`
			ObjectRefs  []string `json:"object_refs"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("parse bundle: %v", err)
	}
	if bundle.Type != "bundle" || bundle.SpecVersion != "2.1" {
		t.Errorf("bundle header = %q/%q", bundle.Type, bundle.SpecVersion)
	}

	raw := w.Body.String()
	if !strings.Contains(raw, "203.0.113.60") || !strings.Contains(raw, "203.0.113.61") {
		t.Error("feed missing confirmed actor IPs")
	}
	if strings.Contains(raw, "198.51.100.60") {
		t.Error("stale (>24h) actor leaked into the feed")
	}
	if strings.Contains(raw, "192.0.2.60") {
		t.Error("unconfirmed actor leaked into the feed")
	}
	if !strings.Contains(raw, "Canary-confirmed") {
		t.Error("confirmed actor not marked canary-confirmed")
	}
	if !strings.Contains(raw, "feed-confirmed"[:12]) {
		t.Errorf("indicator name missing actor key: %s", raw[:200])
	}
}

func TestFeedSTIXEmptyWhenNoConfirmedActors(t *testing.T) {
	srv, _ := newTestServer(t)
	cookie := loginCookie(t, srv)
	w := do(withCookie(httptest.NewRequest(http.MethodGet, "/api/v1/feeds/stix", nil), cookie), srv.Routes())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var bundle struct {
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.Objects) != 0 {
		t.Errorf("empty feed must have no objects, got %d", len(bundle.Objects))
	}
}
