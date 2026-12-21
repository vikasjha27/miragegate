package reactor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

func TestCloudflarePusherEnabled(t *testing.T) {
	if NewCloudflarePusher("", "a", "l").Enabled() {
		t.Error("missing token → disabled")
	}
	if NewCloudflarePusher("t", "", "l").Enabled() {
		t.Error("missing account → disabled")
	}
	if NewCloudflarePusher("t", "a", "").Enabled() {
		t.Error("missing list → disabled")
	}
	if !NewCloudflarePusher("t", "a", "l").Enabled() {
		t.Error("full credentials → enabled")
	}
}

// captureServer records IP-list item pushes.
func captureServer(t *testing.T, mu *sync.Mutex, pushes *[]map[string]string, failures int) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/accounts/acct-1/ip_lists/list-1/items") {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer cf-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var item map[string]string
		_ = json.Unmarshal(body, &item)
		if failures > 0 {
			failures--
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"ip already in list"}]}`))
			return
		}
		mu.Lock()
		*pushes = append(*pushes, item)
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEnginePushesFlaggedIPsToCloudflare(t *testing.T) {
	st := newMemStore(t)
	eng := NewEngine(ModeBlock, st, filepath.Join(t.TempDir(), "map"), "", "", nil)

	var (
		mu     sync.Mutex
		pushes []map[string]string
	)
	srv := captureServer(t, &mu, &pushes, 0)

	eng.SetCloudflare("cf-test-token", "acct-1", "list-1")
	cf := eng.Cloudflare()
	if cf == nil {
		t.Fatal("pusher not configured")
	}
	cf.BaseURL = srv.URL

	// A blocked detection must push every linked IP.
	eng.Handle(model.Detection{
		ActorKey: "abcdef0123456789",
		Score:    90,
		Status:   model.StatusBlocked,
		IPs:      []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"},
	})

	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(pushes)
		mu.Unlock()
		if n >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(pushes) != 3 {
		t.Fatalf("pushes = %d, want 3", len(pushes))
	}
	seen := map[string]bool{}
	for _, p := range pushes {
		seen[p["ip"]] = true
		if !strings.Contains(p["comment"], "abcdef012345") {
			t.Errorf("comment missing actor attribution: %q", p["comment"])
		}
	}
	for _, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		if !seen[ip] {
			t.Errorf("IP %s not pushed", ip)
		}
	}
}

func TestEngineDoesNotPushInObserveMode(t *testing.T) {
	st := newMemStore(t)
	eng := NewEngine(ModeObserve, st, filepath.Join(t.TempDir(), "map"), "", "", nil)

	var (
		mu     sync.Mutex
		pushes []map[string]string
	)
	srv := captureServer(t, &mu, &pushes, 0)
	eng.SetCloudflare("cf-test-token", "acct-1", "list-1")
	eng.Cloudflare().BaseURL = srv.URL

	// Observe mode keeps actors "observed" → no edge push.
	eng.Handle(model.Detection{ActorKey: "k", Score: 90, Status: model.StatusObserved,
		IPs: []string{"203.0.113.20"}})
	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(pushes) != 0 {
		t.Errorf("observe mode pushed %d IPs, want 0", len(pushes))
	}
}

func TestPushIPErrorEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"ip already in list"}]}`))
	}))
	defer srv.Close()

	p := NewCloudflarePusher("t", "a", "l")
	p.BaseURL = srv.URL
	err := p.PushIP(context.Background(), "1.2.3.4", "test")
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "ip already in list") {
		t.Errorf("error should surface the Cloudflare message: %v", err)
	}
}

func TestCloudflareSettingsOnEngine(t *testing.T) {
	st := newMemStore(t)
	eng := NewEngine(ModeObserve, st, "", "", "", nil)

	token, account, list := eng.CloudflareConfig()
	if token != "" || account != "" || list != "" {
		t.Errorf("fresh engine cf config = %q/%q/%q", token, account, list)
	}

	eng.SetCloudflare("tok", "acct", "list")
	token, account, list = eng.CloudflareConfig()
	if token != "tok" || account != "acct" || list != "list" {
		t.Errorf("cf config = %q/%q/%q", token, account, list)
	}

	eng.SetCloudflare("", "", "")
	if eng.Cloudflare() != nil {
		t.Error("empty credentials should disable the pusher")
	}
}
