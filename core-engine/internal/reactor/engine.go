// Package reactor implements MirageGate's pluggable action engine. On every
// confirmed detection it applies the configured mode (observe / block /
// honeypot), regenerates the Nginx/Caddy actor map, and dispatches signed
// JSON webhooks.
package reactor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

// Mode is the reactor action mode.
type Mode string

const (
	ModeObserve  Mode = "observe"
	ModeBlock    Mode = "block"
	ModeHoneypot Mode = "honeypot"
)

// ParseMode validates a mode string, defaulting to observe.
func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModeBlock:
		return ModeBlock
	case ModeHoneypot:
		return ModeHoneypot
	default:
		return ModeObserve
	}
}

// StatusListener is notified whenever an actor's effective status changes
// (detection handling, policy re-evaluation, manual override). The v1.2.0
// SIEM forwarder subscribes to emit honeypot-route events.
type StatusListener func(d model.Detection, status string)

// Enforcement action tokens returned by ForwardAuthAction (v1.4.0). They
// match the semantics every reverse-proxy auth integration expects:
// allow → HTTP 200, block → HTTP 403, honeypot → divert to the decoy.
const (
	ActionAllow    = "allow"
	ActionBlock    = "block"
	ActionHoneypot = "honeypot"
)

// enforceEntry is one in-memory enforcement verdict (ForwardAuth hot path).
type enforceEntry struct {
	Action   string // block | honeypot
	ActorKey string
}

// Engine applies the configured action to confirmed detections.
type Engine struct {
	mu             sync.Mutex
	mode           Mode
	store          store.StateStore
	mapWriter      *MapWriter
	webhook        *Webhook
	cf             *CloudflarePusher
	statusListener StatusListener
	logf           func(format string, args ...any)

	// v1.4.0 in-memory enforcement snapshot backing the sub-millisecond
	// ForwardAuth endpoint: IP-keyed and ActorKey-keyed verdict maps,
	// rebuilt on every map regeneration. The hot path never touches
	// SQLite — only this mutex-protected memory.
	ipActions    map[string]enforceEntry
	actorActions map[string]enforceEntry
}

// SetStatusListener registers a status-change callback (nil to disable).
func (e *Engine) SetStatusListener(fn StatusListener) {
	e.mu.Lock()
	e.statusListener = fn
	e.mu.Unlock()
}

// notifyStatus invokes the status listener, if any.
func (e *Engine) notifyStatus(d model.Detection, status string) {
	e.mu.Lock()
	fn := e.statusListener
	e.mu.Unlock()
	if fn != nil {
		fn(d, status)
	}
}

// NewEngine wires the reactor. mapPath is the file regenerated on every
// detection (e.g. <EXPORT_DIR>/miragegate_actors.map). webhookURL/secret may
// be empty, which disables webhook dispatch.
func NewEngine(mode Mode, st store.StateStore, mapPath, webhookURL, webhookSecret string, logf func(string, ...any)) *Engine {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	e := &Engine{
		mode:      ParseMode(string(mode)),
		store:     st,
		mapWriter: NewMapWriter(mapPath),
		webhook:   NewWebhook(webhookURL, webhookSecret),
		logf:      logf,
	}
	return e
}

// Mode reports the active mode.
func (e *Engine) Mode() Mode {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.mode
}

// SetMode switches the reactor mode at runtime.
func (e *Engine) SetMode(m Mode) {
	e.mu.Lock()
	e.mode = ParseMode(string(m))
	e.mu.Unlock()
}

// SetWebhook swaps the webhook dispatcher at runtime (settings panel). An
// empty URL disables webhook delivery.
func (e *Engine) SetWebhook(url, secret string) {
	e.mu.Lock()
	e.webhook = NewWebhook(url, secret)
	e.mu.Unlock()
}

// WebhookConfig returns the current webhook URL and signing secret.
func (e *Engine) WebhookConfig() (string, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.webhook == nil {
		return "", ""
	}
	return e.webhook.URL, e.webhook.Secret
}

// Webhook returns the current webhook dispatcher (may be disabled).
func (e *Engine) Webhook() *Webhook {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.webhook
}

// SetCloudflare configures (or, with empty credentials, disables) the
// Cloudflare IP-list edge pusher.
func (e *Engine) SetCloudflare(token, accountID, listID string) {
	e.mu.Lock()
	if token == "" && accountID == "" && listID == "" {
		e.cf = nil
	} else {
		e.cf = NewCloudflarePusher(token, accountID, listID)
	}
	e.mu.Unlock()
}

// Cloudflare returns the current pusher (may be nil/disabled).
func (e *Engine) Cloudflare() *CloudflarePusher {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cf
}

// CloudflareConfig returns the current pusher credentials.
func (e *Engine) CloudflareConfig() (token, accountID, listID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cf == nil {
		return "", "", ""
	}
	return e.cf.Token, e.cf.AccountID, e.cf.ListID
}

// ApplyPolicy re-evaluates every persisted actor against the current mode and
// the given detection threshold, then regenerates the actor map immediately.
//
// Actors at/above the threshold (or canary-confirmed) receive the status
// matching the active mode (block → blocked, honeypot → honeypotted, observe →
// observed). Actors below the threshold keep their status, so manual overrides
// on quiet actors are never silently reverted. syncStatus, if non-nil, is
// called for every actor whose status changed (keeps live correlator sessions
// in sync). Returns the number of actors updated.
//
// This is what makes toggling observe → honeypot in the settings UI take
// effect on the exported Nginx/Caddy map instantly, without new traffic.
func (e *Engine) ApplyPolicy(threshold int, syncStatus func(actorKey, status string)) (int, error) {
	e.mu.Lock()
	mode := e.mode
	e.mu.Unlock()

	if e.store == nil {
		return 0, nil
	}
	actors, err := e.store.ListActors()
	if err != nil {
		return 0, fmt.Errorf("reactor: list actors: %w", err)
	}

	updated := 0
	for i := range actors {
		a := actors[i]
		if !a.Confirmed && a.Score < threshold {
			continue // quiet actors keep their status
		}
		var status string
		switch mode {
		case ModeBlock:
			status = model.StatusBlocked
		case ModeHoneypot:
			status = model.StatusHoneypot
		default:
			status = model.StatusObserved
		}
		if a.Status != status {
			a.Status = status
			_ = e.store.UpsertActor(&a)
			updated++
			if syncStatus != nil {
				syncStatus(a.Key, status)
			}
			e.notifyStatus(model.Detection{
				ActorKey: a.Key, Score: a.Score, Status: status,
				IPs: a.IPs, Confirmed: a.Confirmed, Timestamp: time.Now().UTC(),
			}, status)
		}
	}

	fresh, err := e.store.ListActors()
	if err != nil {
		return updated, fmt.Errorf("reactor: reload actors: %w", err)
	}
	if err := e.mapWriter.Write(fresh); err != nil {
		return updated, fmt.Errorf("reactor: map write: %w", err)
	}
	e.refreshEnforcement(fresh)
	e.logf("reactor: policy applied (mode=%s threshold=%d) — %d actor(s) updated, map regenerated",
		mode, threshold, updated)
	return updated, nil
}

// ApplyManualAction forces an actor's status (block | honeypot | clear),
// persists it to the cold store, and regenerates the Nginx/Caddy actor map.
// "clear" reverts the actor to passive observation. It returns the status
// applied, or an error for unknown actions.
func (e *Engine) ApplyManualAction(actorKey, action string) (string, error) {
	var status string
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "block":
		status = model.StatusBlocked
	case "honeypot":
		status = model.StatusHoneypot
	case "clear", "observe":
		status = model.StatusObserved
	default:
		return "", fmt.Errorf("reactor: unknown action %q (want block|honeypot|clear)", action)
	}

	e.mu.Lock()
	score := 0
	var refreshed []model.Actor
	if e.store != nil {
		if a, ok := e.store.GetActor(actorKey); ok {
			a.Status = status
			score = a.Score
			_ = e.store.UpsertActor(a)
		}
		if actors, err := e.store.ListActors(); err == nil {
			if werr := e.mapWriter.Write(actors); werr != nil {
				e.logf("reactor: map write failed: %v", werr)
			}
			refreshed = actors
		}
	}
	e.mu.Unlock()
	// refreshEnforcement takes e.mu itself — call it outside the lock.
	if refreshed != nil {
		e.refreshEnforcement(refreshed)
	}

	e.logf("reactor: manual action %q on actor %s… → %s", action, trunc(actorKey, 12), status)
	e.notifyStatus(model.Detection{
		ActorKey: actorKey, Score: score, Status: status, Timestamp: time.Now().UTC(),
	}, status)
	return status, nil
}

// refreshEnforcement rebuilds the in-memory ForwardAuth snapshot from the
// current actor set. Called right after every actor-map regeneration so the
// sub-millisecond auth endpoint and the exported Nginx map never disagree.
// Callers must NOT hold e.mu (this takes it).
func (e *Engine) refreshEnforcement(actors []model.Actor) {
	ipMap := make(map[string]enforceEntry, len(actors))
	actorMap := make(map[string]enforceEntry, len(actors))
	for _, a := range actors {
		action := actionFor(a)
		if action != ActionBlock && action != ActionHoneypot {
			continue // allow-by-absence: observe/unseen actors need no entry
		}
		en := enforceEntry{Action: action, ActorKey: a.Key}
		actorMap[a.Key] = en
		for _, ip := range a.IPs {
			ipMap[ip] = en
		}
	}
	e.mu.Lock()
	e.ipActions = ipMap
	e.actorActions = actorMap
	e.mu.Unlock()
}

// PrimeEnforcement loads the persisted actor set once at startup so the
// ForwardAuth endpoint enforces immediately after a restart — before any
// new detection arrives (the exported map behaves the same way on reload).
func (e *Engine) PrimeEnforcement() {
	if e.store == nil {
		return
	}
	if actors, err := e.store.ListActors(); err == nil {
		e.refreshEnforcement(actors)
	}
}

// ForwardAuthAction resolves the enforcement verdict for a reverse-proxy
// authentication subrequest (Traefik ForwardAuth / Nginx auth_request /
// Envoy ext_authz contract). It is the hot path: pure in-memory map lookups
// behind one mutex, zero SQLite, no allocations on the allow path.
//
// actorKey (the X-MirageGate-Actor mesh header) wins over the source IP, so
// service-mesh propagation survives NAT/proxy chains. Returns the action
// ("allow" | "block" | "honeypot") and the matched actor key ("" on allow).
func (e *Engine) ForwardAuthAction(ip, actorKey string) (string, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if actorKey != "" {
		if en, ok := e.actorActions[actorKey]; ok {
			return en.Action, en.ActorKey
		}
	}
	if ip != "" {
		if en, ok := e.ipActions[ip]; ok {
			return en.Action, en.ActorKey
		}
	}
	return ActionAllow, ""
}

// statusFor maps the mode onto the actor status persisted in the store.
func (e *Engine) statusFor() string {
	switch e.mode {
	case ModeBlock:
		return model.StatusBlocked
	case ModeHoneypot:
		return model.StatusHoneypot
	default:
		return model.StatusObserved
	}
}

// Handle is the reactor entrypoint: it records the action taken for a
// detection, rewrites the actor map, and fires the webhook asynchronously.
func (e *Engine) Handle(d model.Detection) {
	e.mu.Lock()
	mode := e.mode
	status := e.statusFor()

	if e.store != nil {
		if a, ok := e.store.GetActor(d.ActorKey); ok {
			a.Status = status
			if d.Confirmed {
				a.Confirmed = true
			}
			_ = e.store.UpsertActor(a)
		}
	}
	actors, err := e.store.ListActors()
	if err == nil {
		if werr := e.mapWriter.Write(actors); werr != nil {
			e.logf("reactor: map write failed: %v", werr)
		}
	}
	e.mu.Unlock()

	// Keep the ForwardAuth snapshot in lockstep with the exported map
	// (refreshEnforcement takes e.mu itself — must run outside the lock).
	if err == nil {
		e.refreshEnforcement(actors)
	}

	e.logf("reactor: actor %s… mode=%s status=%s score=%d%s",
		trunc(d.ActorKey, 12), mode, status, d.Score, suppressedSuffix(d))
	e.notifyStatus(d, status)

	// Suppressed detections (authorized red-team drills, v1.3.0) keep
	// internal enforcement state but mute every EXTERNAL integration:
	// signed webhooks and the Cloudflare edge push.
	if e.webhook != nil && e.webhook.Enabled() && !d.Suppressed {
		go func(det model.Detection) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := e.webhook.Dispatch(ctx, det); err != nil {
				e.logf("reactor: webhook dispatch failed: %v", err)
			}
		}(d)
	}

	// Edge push: confirmed malicious / honeypotted actors are pushed to the
	// Cloudflare IP list (when configured) so enforcement happens upstream.
	e.mu.Lock()
	cf := e.cf
	e.mu.Unlock()
	if cf != nil && cf.Enabled() && !d.Suppressed &&
		(status == model.StatusBlocked || status == model.StatusHoneypot) {
		go func(det model.Detection, pusher *CloudflarePusher) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			comment := fmt.Sprintf("miragegate actor %s score=%d", trunc(det.ActorKey, 12), det.Score)
			for _, err := range pusher.PushIPs(ctx, det.IPs, comment) {
				e.logf("reactor: cloudflare push: %v", err)
			}
		}(d, cf)
	}
}

// MapWriter renders the Nginx/Caddy actor action map. Two maps are emitted:
//
//  1. An IP-keyed enforcement map for edge/proxy enforcement (block or
//     reroute flagged source IPs to the honeypot):
//
//     map $remote_addr $mg_action {
//     default      "observe";
//     "203.0.113.10" "block";
//     }
//
//  2. An ActorKey map for service-mesh propagation via the
//     X-MirageGate-Actor request header:
//
//     map $http_x_miragegate_actor $mg_actor_action {
//     default      "observe";
//     "<key>"      "block";
//     }
//
// Writes are atomic (tmp file + rename) so consumers never see a partial map.
type MapWriter struct {
	Path string
}

// NewMapWriter builds a writer for the given path.
func NewMapWriter(path string) *MapWriter { return &MapWriter{Path: path} }

// actionFor maps an actor's status onto a map action token.
func actionFor(a model.Actor) string {
	switch a.Status {
	case model.StatusBlocked:
		return "block"
	case model.StatusHoneypot:
		return "honeypot"
	default:
		if a.Confirmed {
			return "observe"
		}
		return "" // default already covers observe
	}
}

// Write regenerates the map file from the current actor set.
func (w *MapWriter) Write(actors []model.Actor) error {
	if w.Path == "" {
		return nil
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# MirageGate actor action map — generated %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&buf, "# actors: %d\n", len(actors))
	fmt.Fprintf(&buf, "#\n# Nginx:  include this file inside http { }\n")
	fmt.Fprintf(&buf, "#         $mg_action       → edge enforcement by source IP\n")
	fmt.Fprintf(&buf, "#         $mg_actor_action → mesh propagation by X-MirageGate-Actor header\n")
	fmt.Fprintf(&buf, "# Caddy:  feed the IP map into @matchers / `map` directives.\n\n")

	// ── IP-keyed enforcement map ──────────────────────────────────────
	buf.WriteString("map $remote_addr $mg_action {\n")
	buf.WriteString("    default \"observe\";\n")
	for _, a := range actors {
		action := actionFor(a)
		if action == "" {
			continue
		}
		for _, ip := range a.IPs {
			fmt.Fprintf(&buf, "    %q %q # actor=%s score=%d\n", ip, action, trunc(a.Key, 12), a.Score)
		}
	}
	buf.WriteString("}\n\n")

	// ── ActorKey propagation map ──────────────────────────────────────
	buf.WriteString("map $http_x_miragegate_actor $mg_actor_action {\n")
	buf.WriteString("    default \"observe\";\n")
	for _, a := range actors {
		action := actionFor(a)
		if action == "" {
			continue
		}
		fmt.Fprintf(&buf, "    %q %q # score=%d ips=%d\n", a.Key, action, a.Score, len(a.IPs))
	}
	buf.WriteString("}\n")

	if dir := filepath.Dir(w.Path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := w.Path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, w.Path)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func suppressedSuffix(d model.Detection) string {
	if d.Suppressed {
		return " [SUPPRESSED: " + d.SuppressionLabel + "]"
	}
	return ""
}
