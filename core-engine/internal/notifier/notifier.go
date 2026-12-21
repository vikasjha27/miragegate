// Package notifier implements MirageGate's asynchronous multi-channel alert
// dispatcher (v1.2.0): Slack, Discord, Microsoft Teams and generic
// HMAC-signed webhooks, with per-actor cooldowns and configurable event
// triggers (notify_on_confirmed, notify_on_canary).
//
// Like the SIEM forwarder, the dispatcher is bounded and non-blocking: alert
// delivery never slows the detection pipeline.
package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// queueSize bounds the in-flight alert queue.
const queueSize = 256

// Config describes the alert channels and policies.
type Config struct {
	SlackURL          string // Slack incoming webhook
	DiscordURL        string // Discord webhook
	TeamsURL          string // Microsoft Teams incoming webhook
	GenericURL        string // generic JSON webhook
	GenericSecret     string // HMAC-SHA256 signing secret (secret)
	CooldownMinutes   int    // per-actor cooldown (0 disables)
	NotifyOnConfirmed bool   // fire on threshold-crossing detections
	NotifyOnCanary    bool   // fire on canary triggers
}

// AnyChannel reports whether at least one channel is configured.
func (c Config) AnyChannel() bool {
	return c.SlackURL != "" || c.DiscordURL != "" || c.TeamsURL != "" || c.GenericURL != ""
}

// Alert is one notification request.
type Alert struct {
	Kind      string // confirmed | canary | test
	ActorKey  string
	Score     int
	Status    string
	IPs       []string
	Factors   []model.ScoreFactor
	BundleID  string
	Detail    string
	Timestamp time.Time
}

// ChannelResult is one channel's verdict from a connectivity test.
type ChannelResult struct {
	Channel string `json:"channel"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail"`
}

// Stats snapshots dispatcher counters.
type Stats struct {
	Sent            int64 `json:"sent"`
	Failed          int64 `json:"failed"`
	SkippedCooldown int64 `json:"skipped_cooldown"`
	SkippedTrigger  int64 `json:"skipped_trigger"`
}

// Notifier dispatches alerts asynchronously to the configured channels.
type Notifier struct {
	mu       sync.RWMutex
	cfg      Config
	client   *http.Client
	queue    chan Alert
	quit     chan struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
	logf     func(format string, args ...any)

	cooldownMu sync.Mutex
	lastAlert  map[string]time.Time

	sent            atomic.Int64
	failed          atomic.Int64
	skippedCooldown atomic.Int64
	skippedTrigger  atomic.Int64
}

// New builds a notifier.
func New(cfg Config, logf func(string, ...any)) *Notifier {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Notifier{
		cfg:       cfg,
		client:    &http.Client{Timeout: 10 * time.Second},
		queue:     make(chan Alert, queueSize),
		quit:      make(chan struct{}),
		logf:      logf,
		lastAlert: make(map[string]time.Time),
	}
}

// SetConfig replaces the channel configuration at runtime.
func (n *Notifier) SetConfig(cfg Config) {
	n.mu.Lock()
	n.cfg = cfg
	n.mu.Unlock()
}

// Config returns the active configuration.
func (n *Notifier) Config() Config {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.cfg
}

// AnyChannelEnabled reports whether at least one channel is configured.
func (n *Notifier) AnyChannelEnabled() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.cfg.AnyChannel()
}

// Notify queues an alert subject to trigger gating and the per-actor
// cooldown. It NEVER blocks; returns false when the alert was skipped or
// dropped.
func (n *Notifier) Notify(a Alert) bool {
	cfg := n.Config()

	// No channels configured → silent no-op success (feature disabled).
	if !cfg.AnyChannel() {
		return true
	}

	// Trigger gating.
	if a.Kind == "canary" && !cfg.NotifyOnCanary {
		n.skippedTrigger.Add(1)
		return false
	}
	if a.Kind == "confirmed" && !cfg.NotifyOnConfirmed {
		n.skippedTrigger.Add(1)
		return false
	}
	if a.Timestamp.IsZero() {
		a.Timestamp = time.Now().UTC()
	}

	// Per-actor cooldown.
	if cfg.CooldownMinutes > 0 && a.ActorKey != "" && a.Kind != "test" {
		n.cooldownMu.Lock()
		if last, ok := n.lastAlert[a.ActorKey]; ok &&
			time.Since(last) < time.Duration(cfg.CooldownMinutes)*time.Minute {
			n.cooldownMu.Unlock()
			n.skippedCooldown.Add(1)
			return false
		}
		n.lastAlert[a.ActorKey] = time.Now()
		if len(n.lastAlert) > 4096 {
			n.pruneCooldownLocked()
		}
		n.cooldownMu.Unlock()
	}

	select {
	case n.queue <- a:
		return true
	default:
		n.logf("notifier: queue full, dropping %s alert", a.Kind)
		return false
	}
}

func (n *Notifier) pruneCooldownLocked() {
	cutoff := time.Now().Add(-time.Hour)
	for key, at := range n.lastAlert {
		if at.Before(cutoff) {
			delete(n.lastAlert, key)
		}
	}
}

// Start launches the dispatch worker.
func (n *Notifier) Start() {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			select {
			case a := <-n.queue:
				n.dispatch(a)
			case <-n.quit:
				for {
					select {
					case a := <-n.queue:
						n.dispatch(a)
					default:
						return
					}
				}
			}
		}
	}()
}

// Stats returns a counter snapshot.
func (n *Notifier) Stats() Stats {
	return Stats{
		Sent:            n.sent.Load(),
		Failed:          n.failed.Load(),
		SkippedCooldown: n.skippedCooldown.Load(),
		SkippedTrigger:  n.skippedTrigger.Load(),
	}
}

// dispatch fans one alert out to every configured channel.
func (n *Notifier) dispatch(a Alert) {
	cfg := n.Config()
	for _, t := range n.targets(a, cfg) {
		if err := n.post(t.ctx, t.url, t.payload, t.headers); err != nil {
			n.failed.Add(1)
			n.logf("notifier: %s delivery failed: %v", t.name, err)
		} else {
			n.sent.Add(1)
		}
	}
}

type channelTarget struct {
	name    string
	url     string
	payload []byte
	headers map[string]string
	ctx     context.Context
}

func (n *Notifier) targets(a Alert, cfg Config) []channelTarget {
	title := AlertTitle(a)
	body := AlertBody(a)

	var targets []channelTarget
	if cfg.SlackURL != "" {
		targets = append(targets, channelTarget{
			name: "slack", url: cfg.SlackURL,
			payload: mustJSON(map[string]string{"text": title + "\n" + body}),
		})
	}
	if cfg.DiscordURL != "" {
		payload, _ := json.Marshal(map[string]any{
			"content": title,
			"embeds": []map[string]any{{
				"title":       title,
				"description": body,
				"color":       discordColor(a.Kind),
				"timestamp":   a.Timestamp.Format(time.RFC3339),
			}},
		})
		targets = append(targets, channelTarget{name: "discord", url: cfg.DiscordURL, payload: payload})
	}
	if cfg.TeamsURL != "" {
		payload, _ := json.Marshal(map[string]any{
			"@type":      "MessageCard",
			"@context":   "https://schema.org/extensions",
			"summary":    title,
			"themeColor": teamsColor(a.Kind),
			"title":      title,
			"text":       body,
		})
		targets = append(targets, channelTarget{name: "teams", url: cfg.TeamsURL, payload: payload})
	}
	if cfg.GenericURL != "" {
		payload, _ := json.Marshal(GenericPayload(a))
		headers := map[string]string{}
		if cfg.GenericSecret != "" {
			headers["X-MirageGate-Signature"] = "sha256=" + SignGeneric(cfg.GenericSecret, payload)
		}
		targets = append(targets, channelTarget{
			name: "generic", url: cfg.GenericURL, payload: payload, headers: headers,
		})
	}
	for i := range targets {
		targets[i].ctx = context.Background()
	}
	return targets
}

func (n *Notifier) post(ctx context.Context, url string, payload []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MirageGate-Notifier/1.3.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// Test synchronously sends a test alert through every configured channel and
// returns per-channel verdicts (POST /api/v1/settings/test-notification).
// The test bypasses cooldowns; trigger gating still applies to production
// alerts only.
func (n *Notifier) Test(ctx context.Context) []ChannelResult {
	cfg := n.Config()
	test := Alert{
		Kind:      "test",
		ActorKey:  "0000000000000000000000000000000000000000000000000000000000000000",
		Score:     0,
		Status:    "test",
		Detail:    "MirageGate notification connectivity test — safe to ignore",
		Timestamp: time.Now().UTC(),
	}
	var results []ChannelResult
	for _, t := range n.targets(test, cfg) {
		if err := n.post(ctx, t.url, t.payload, t.headers); err != nil {
			results = append(results, ChannelResult{Channel: t.name, OK: false, Detail: err.Error()})
		} else {
			results = append(results, ChannelResult{Channel: t.name, OK: true, Detail: "delivered"})
		}
	}
	return results
}

// Stop shuts the dispatcher down (5s drain budget).
func (n *Notifier) Stop() {
	n.stopOnce.Do(func() { close(n.quit) })
	done := make(chan struct{})
	go func() {
		n.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		n.logf("notifier: shutdown timed out draining the queue")
	}
}

// ── message rendering ────────────────────────────────────────────────────

// AlertTitle renders the headline for an alert.
func AlertTitle(a Alert) string {
	switch a.Kind {
	case "canary":
		return "⚡ MirageGate — CANARY token triggered"
	case "test":
		return "🧪 MirageGate — test notification"
	default:
		return "🚨 MirageGate — actor confirmed (threshold crossed)"
	}
}

// AlertBody renders the markdown-ish body lines for an alert.
func AlertBody(a Alert) string {
	lines := []string{
		fmt.Sprintf("• Actor: `%s`", shortKey(a.ActorKey)),
		fmt.Sprintf("• Score: %d/100 · Status: %s", a.Score, statusLabel(a.Status)),
	}
	if len(a.IPs) > 0 {
		shown := a.IPs
		more := 0
		if len(shown) > 8 {
			more = len(shown) - 8
			shown = shown[:8]
		}
		suffix := ""
		if more > 0 {
			suffix = fmt.Sprintf(" (+%d more)", more)
		}
		lines = append(lines, "• Proxy IPs: "+joinCSV(shown)+suffix)
	}
	if len(a.Factors) > 0 {
		ids := make([]string, 0, len(a.Factors))
		for _, f := range a.Factors {
			ids = append(ids, f.ID)
		}
		lines = append(lines, "• Factors: "+joinCSV(ids))
	}
	if a.BundleID != "" {
		lines = append(lines, "• Evidence bundle: `"+shortKey(a.BundleID)+"…` (SHA-256 sealed)")
	}
	if a.Detail != "" {
		lines = append(lines, "• Detail: "+a.Detail)
	}
	lines = append(lines, "• Time: "+a.Timestamp.UTC().Format(time.RFC3339))
	return strings.Join(lines, "\n")
}

// GenericPayload is the JSON body for the generic webhook channel.
func GenericPayload(a Alert) map[string]any {
	return map[string]any{
		"event":     "miragegate.alert",
		"kind":      a.Kind,
		"actor_key": a.ActorKey,
		"score":     a.Score,
		"status":    a.Status,
		"ips":       a.IPs,
		"factors":   a.Factors,
		"bundle_id": a.BundleID,
		"detail":    a.Detail,
		"timestamp": a.Timestamp,
	}
}

// SignGeneric computes the HMAC-SHA256 signature (hex) for a generic webhook
// payload — the same scheme used by detection webhooks.
func SignGeneric(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func discordColor(kind string) int {
	switch kind {
	case "canary":
		return 15624128 // fuchsia
	case "test":
		return 3066993 // cyan
	default:
		return 15158332 // rose
	}
}

func teamsColor(kind string) string {
	switch kind {
	case "canary":
		return "D946EF"
	case "test":
		return "06B6D4"
	default:
		return "E11D48"
	}
}

func statusLabel(status string) string {
	switch status {
	case "blocked":
		return "BLOCKED"
	case "honeypotted":
		return "HONEYPOTTED"
	default:
		return "MONITORING"
	}
}

func joinCSV(vals []string) string { return strings.Join(vals, ", ") }

func shortKey(key string) string {
	if len(key) > 12 {
		return key[:12]
	}
	return key
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
