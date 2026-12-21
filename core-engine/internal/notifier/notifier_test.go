package notifier

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

func testAlert(kind string) Alert {
	return Alert{
		Kind:      kind,
		ActorKey:  "e9d1c0a46ee09dc7808c53612bb2e4c466deeb127ed022ca4442907a322a859f",
		Score:     100,
		Status:    "honeypotted",
		IPs:       []string{"203.0.113.10", "203.0.113.11"},
		Factors:   []model.ScoreFactor{{ID: "instant_confirmation", Points: 100}},
		BundleID:  "bundle-123",
		Detail:    "canary credential used",
		Timestamp: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
	}
}

type capture struct {
	mu      sync.Mutex
	bodies  []string
	headers []http.Header
}

func (c *capture) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies = append(c.bodies, string(body))
		c.headers = append(c.headers, r.Header.Clone())
		c.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
}

func waitFor(t *testing.T, c *capture, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c.mu.Lock()
		got := len(c.bodies)
		c.mu.Unlock()
		if got >= n || time.Now().After(deadline) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestChannelPayloads(t *testing.T) {
	var slack, discord, teams, generic capture
	slackSrv := httptest.NewServer(slack.handler())
	discordSrv := httptest.NewServer(discord.handler())
	teamsSrv := httptest.NewServer(teams.handler())
	genericSrv := httptest.NewServer(generic.handler())
	defer slackSrv.Close()
	defer discordSrv.Close()
	defer teamsSrv.Close()
	defer genericSrv.Close()

	n := New(Config{
		SlackURL:          slackSrv.URL,
		DiscordURL:        discordSrv.URL,
		TeamsURL:          teamsSrv.URL,
		GenericURL:        genericSrv.URL,
		GenericSecret:     "hush",
		NotifyOnConfirmed: true,
		NotifyOnCanary:    true,
	}, nil)
	n.Start()
	defer n.Stop()

	n.Notify(testAlert("canary"))
	waitFor(t, &slack, 1)
	waitFor(t, &discord, 1)
	waitFor(t, &teams, 1)
	waitFor(t, &generic, 1)

	// Slack: plain {"text": ...}
	slack.mu.Lock()
	var slackPayload map[string]string
	json.Unmarshal([]byte(slack.bodies[0]), &slackPayload)
	slack.mu.Unlock()
	if !strings.Contains(slackPayload["text"], "CANARY token triggered") {
		t.Errorf("slack text = %q", slackPayload["text"])
	}

	// Discord: content + embeds with color
	discord.mu.Lock()
	var discordPayload struct {
		Content string           `json:"content"`
		Embeds  []map[string]any `json:"embeds"`
	}
	json.Unmarshal([]byte(discord.bodies[0]), &discordPayload)
	discord.mu.Unlock()
	if len(discordPayload.Embeds) != 1 || discordPayload.Embeds[0]["color"] == nil {
		t.Errorf("discord payload = %+v", discordPayload)
	}

	// Teams: MessageCard
	teams.mu.Lock()
	var teamsPayload map[string]any
	json.Unmarshal([]byte(teams.bodies[0]), &teamsPayload)
	teams.mu.Unlock()
	if teamsPayload["@type"] != "MessageCard" || teamsPayload["themeColor"] != "D946EF" {
		t.Errorf("teams payload = %+v", teamsPayload)
	}

	// Generic: JSON + valid HMAC signature header
	generic.mu.Lock()
	body := generic.bodies[0]
	sig := generic.headers[0].Get("X-MirageGate-Signature")
	generic.mu.Unlock()
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("generic signature missing: %q", sig)
	}
	mac := hmac.New(sha256.New, []byte("hush"))
	mac.Write([]byte(body))
	if sig != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Error("generic HMAC signature mismatch")
	}
	var gp map[string]any
	if err := json.Unmarshal([]byte(body), &gp); err != nil {
		t.Fatalf("generic payload not JSON: %v", err)
	}
	if gp["event"] != "miragegate.alert" || gp["kind"] != "canary" {
		t.Errorf("generic payload = %+v", gp)
	}
}

func TestPerActorCooldown(t *testing.T) {
	var cap capture
	srv := httptest.NewServer(cap.handler())
	defer srv.Close()

	n := New(Config{
		GenericURL:        srv.URL,
		CooldownMinutes:   15,
		NotifyOnConfirmed: true,
	}, nil)
	n.Start()
	defer n.Stop()

	n.Notify(testAlert("confirmed"))
	waitFor(t, &cap, 1)

	// Same actor within cooldown → skipped.
	if n.Notify(testAlert("confirmed")) {
		t.Error("second alert within cooldown should be skipped")
	}
	// Different actor → delivered.
	other := testAlert("confirmed")
	other.ActorKey = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	n.Notify(other)
	waitFor(t, &cap, 2)

	if stats := n.Stats(); stats.SkippedCooldown != 1 {
		t.Errorf("skipped_cooldown = %d, want 1", stats.SkippedCooldown)
	}
	// The Sent counter increments after the HTTP response lands, which can
	// trail server-side receipt — poll briefly instead of racing.
	deadline := time.Now().Add(3 * time.Second)
	for n.Stats().Sent < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if stats := n.Stats(); stats.Sent < 2 {
		t.Errorf("sent = %d, want >= 2", stats.Sent)
	}
}

func TestTriggerGating(t *testing.T) {
	var cap capture
	srv := httptest.NewServer(cap.handler())
	defer srv.Close()

	n := New(Config{
		GenericURL:        srv.URL,
		CooldownMinutes:   0, // off so gating is isolated
		NotifyOnConfirmed: false,
		NotifyOnCanary:    true,
	}, nil)
	n.Start()
	defer n.Stop()

	// confirmed trigger disabled → skipped
	n.Notify(testAlert("confirmed"))
	// canary trigger enabled → delivered
	n.Notify(testAlert("canary"))
	waitFor(t, &cap, 1)

	stats := n.Stats()
	if stats.SkippedTrigger != 1 {
		t.Errorf("skipped_trigger = %d, want 1", stats.SkippedTrigger)
	}
	cap.mu.Lock()
	body := cap.bodies[0]
	cap.mu.Unlock()
	if !strings.Contains(body, `"kind":"canary"`) {
		t.Errorf("delivered alert should be the canary one: %s", body)
	}
}

func TestNoChannelsConfigured(t *testing.T) {
	n := New(Config{}, nil)
	if n.AnyChannelEnabled() {
		t.Error("empty config should have no channels")
	}
	if !n.Notify(testAlert("canary")) {
		t.Error("notify with no channels should be a silent no-op success")
	}
}

func TestTestEndpointResults(t *testing.T) {
	var okSrv capture
	okHandler := httptest.NewServer(okSrv.handler())
	defer okHandler.Close()
	failHandler := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failHandler.Close()

	n := New(Config{
		SlackURL:          okHandler.URL,
		GenericURL:        failHandler.URL,
		NotifyOnConfirmed: true,
	}, nil)

	results := n.Test(context.Background())
	if len(results) != 2 {
		t.Fatalf("results = %+v, want 2 channels", results)
	}
	byChannel := map[string]bool{}
	for _, r := range results {
		byChannel[r.Channel] = r.OK
	}
	if !byChannel["slack"] {
		t.Error("slack channel should pass")
	}
	if byChannel["generic"] {
		t.Error("generic channel (500 server) should fail")
	}
}

func TestSetConfigSwapsChannels(t *testing.T) {
	n := New(Config{}, nil)
	if n.AnyChannelEnabled() {
		t.Error("fresh notifier should be empty")
	}
	n.SetConfig(Config{TeamsURL: "https://teams.example/x", CooldownMinutes: 5})
	if !n.AnyChannelEnabled() {
		t.Error("SetConfig should enable channels")
	}
	cfg := n.Config()
	if cfg.TeamsURL == "" || cfg.CooldownMinutes != 5 {
		t.Errorf("config = %+v", cfg)
	}
}
