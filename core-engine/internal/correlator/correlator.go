package correlator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

// DefaultAllowlistCIDRs are trusted by default so health checks and internal
// monitoring never pollute actor correlation. Overridable via the
// allowlist_cidrs setting.
var DefaultAllowlistCIDRs = []string{"127.0.0.1/32", "::1/128"}

// maxSessionEvents bounds the in-memory event ring per session so long-lived
// actors cannot grow the correlator without limit. The cold store keeps the
// full history for forensics.
const maxSessionEvents = 500

// honeypotLinkRetry is how long AttachHoneypotEvent/ConfirmCanary wait for a
// not-yet-ingested access log line before falling back to a synthetic
// session. Honeypot callbacks travel a faster path than log tailing, so an
// immediate synthetic session would fork phantom telemetry actors for IPs
// whose log lines are still in the tailer's buffer. Tests shorten this.
var honeypotLinkRetry = 1500 * time.Millisecond

// llmHit records the last LLM-route hit for cadence analysis.
type llmHit struct {
	ts   time.Time
	hash string
}

// Session is one correlated actor: every event sharing an ActorKey collapses
// into it regardless of source IP.
type Session struct {
	Key        string
	FirstSeen  time.Time
	LastSeen   time.Time
	Score      int
	Status     string
	Confirmed  bool
	Exported   bool
	EventCount int
	Factors    []model.ScoreFactor
	IPs        map[string]time.Time // ip -> last seen (velocity window)

	// Suppressed latches once an event matches an active mute_alerts
	// red-team suppression rule; the label is the rule's name. External
	// alerts stay muted for the session's lifetime (audit story).
	Suppressed       bool
	SuppressionLabel string

	// events is a bounded ring of the most recent RequestEvents.
	Events []model.RequestEvent

	factorSet  map[string]bool
	reconHits  map[string]bool
	mutClasses map[string]map[ExploitClass]bool // cluster -> classes seen
	mutValues  map[string]map[string]bool       // cluster -> payload fingerprints
	lastLLM    *llmHit
}

func newSession(key string, at time.Time) *Session {
	return &Session{
		Key:        key,
		FirstSeen:  at,
		LastSeen:   at,
		Status:     model.StatusObserved,
		IPs:        make(map[string]time.Time),
		factorSet:  make(map[string]bool),
		reconHits:  make(map[string]bool),
		mutClasses: make(map[string]map[ExploitClass]bool),
		mutValues:  make(map[string]map[string]bool),
	}
}

func (s *Session) record(e model.RequestEvent) {
	if s.FirstSeen.IsZero() || e.Timestamp.Before(s.FirstSeen) {
		s.FirstSeen = e.Timestamp
	}
	if e.Timestamp.After(s.LastSeen) {
		s.LastSeen = e.Timestamp
	}
	s.EventCount++
	s.Events = append(s.Events, e)
	if len(s.Events) > maxSessionEvents {
		s.Events = s.Events[len(s.Events)-maxSessionEvents:]
	}
}

func (s *Session) pruneIPs(now time.Time, window time.Duration) {
	for ip, at := range s.IPs {
		if now.Sub(at) > window {
			delete(s.IPs, ip)
		}
	}
}

func (s *Session) ipList() []string {
	out := make([]string, 0, len(s.IPs))
	for ip := range s.IPs {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func (s *Session) snapshot() model.Actor {
	return model.Actor{
		Key:              s.Key,
		FirstSeen:        s.FirstSeen,
		LastSeen:         s.LastSeen,
		Score:            s.Score,
		Status:           s.Status,
		IPs:              s.ipList(),
		EventCount:       s.EventCount,
		Confirmed:        s.Confirmed,
		Factors:          append([]model.ScoreFactor{}, s.Factors...),
		Suppressed:       s.Suppressed,
		SuppressionLabel: s.SuppressionLabel,
	}
}

func (s *Session) hasFactor(id string) bool { return s.factorSet[id] }

// Option configures a Correlator.
type Option func(*Correlator)

// WithThreshold sets the detection threshold (0–100).
func WithThreshold(n int) Option { return func(c *Correlator) { c.threshold = n } }

// WithWindow sets the sliding-window TTL for session display state.
func WithWindow(d time.Duration) Option { return func(c *Correlator) { c.window = d } }

// WithExporter attaches the forensic bundle exporter.
func WithExporter(e *BundleExporter) Option { return func(c *Correlator) { c.exporter = e } }

// WithOnDetection registers the reactor callback fired on confirmed detections.
func WithOnDetection(f func(model.Detection)) Option {
	return func(c *Correlator) { c.onDetection = f }
}

// WithLogger sets the log function.
func WithLogger(f func(format string, args ...any)) Option {
	return func(c *Correlator) {
		if f != nil {
			c.logf = f
		}
	}
}

// Correlator links events into ActorSessions, scores them, and fires the
// forensic/reactor pipeline on threshold crossing. It is safe for concurrent
// use; all session state is guarded by one mutex.
type Correlator struct {
	mu          sync.Mutex
	store       store.StateStore
	scorer      *Scorer
	exporter    *BundleExporter
	threshold   int
	window      time.Duration
	sessions    map[string]*Session
	onDetection func(model.Detection)
	logf        func(format string, args ...any)

	// canaryAlerts counts honeypot canary confirmations. It is persisted to
	// the store so the KPI survives restarts. Guarded by mu.
	canaryAlerts int

	// allowlist holds trusted CIDRs whose source IPs bypass correlation
	// entirely (health checks, internal monitoring). Guarded by mu.
	allowlist []*net.IPNet
	// allowlistBypasses counts events skipped due to the allowlist.
	allowlistBypasses uint64

	// suppressionRules is the red-team suppression snapshot (v1.3.0),
	// reloaded from the store on every rule CRUD. Guarded by mu.
	suppressionRules []model.SuppressionRule
	// suppressionBypasses counts events skipped due to bypass_all rules.
	suppressionBypasses uint64

	// wg tracks deferred honeypot-telemetry attaches (see
	// AttachHoneypotEvent) so shutdown can drain them.
	wg sync.WaitGroup
}

// SetSuppressionRules replaces the active red-team suppression snapshot.
func (c *Correlator) SetSuppressionRules(rules []model.SuppressionRule) {
	c.mu.Lock()
	c.suppressionRules = rules
	c.mu.Unlock()
}

// SuppressionBypasses returns how many events were skipped due to an active
// bypass_all suppression rule.
func (c *Correlator) SuppressionBypasses() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.suppressionBypasses
}

// activeSuppressionLocked returns the active rule matching e (enabled and
// unexpired), if any. Caller holds mu.
func (c *Correlator) activeSuppressionLocked(e model.RequestEvent, now time.Time) *model.SuppressionRule {
	for i := range c.suppressionRules {
		r := &c.suppressionRules[i]
		if !r.SuppressionActive(now) {
			continue
		}
		if r.Matches(e) {
			return r
		}
	}
	return nil
}

// New builds a Correlator on top of the given store.
func New(st store.StateStore, opts ...Option) *Correlator {
	c := &Correlator{
		store:     st,
		scorer:    NewScorer(),
		threshold: 75,
		window:    10 * time.Minute,
		sessions:  make(map[string]*Session),
		logf:      func(string, ...any) {},
	}
	for _, opt := range opts {
		opt(c)
	}
	// Restore the persisted canary alert counter.
	if st != nil {
		if v, ok := st.GetSetting("canary_alerts"); ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				c.canaryAlerts = n
			}
		}
	}
	// Default trusted allowlist (loopback health checks / monitoring).
	_ = c.SetAllowlist(DefaultAllowlistCIDRs)
	return c
}

// SetAllowlist replaces the trusted CIDR allowlist. Bare IPs are accepted
// (expanded to /32 or /128). Invalid entries return an error and leave the
// previous allowlist in place.
func (c *Correlator) SetAllowlist(cidrs []string) error {
	var nets []*net.IPNet
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if !strings.Contains(cidr, "/") {
			ip := net.ParseIP(cidr)
			if ip == nil {
				return fmt.Errorf("correlator: invalid allowlist entry %q", cidr)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			cidr = fmt.Sprintf("%s/%d", cidr, bits)
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("correlator: invalid allowlist CIDR %q: %w", cidr, err)
		}
		nets = append(nets, n)
	}
	c.mu.Lock()
	c.allowlist = nets
	c.mu.Unlock()
	return nil
}

// IsAllowlisted reports whether ip belongs to a trusted CIDR. Allowlisted
// sources bypass correlation entirely.
func (c *Correlator) IsAllowlisted(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.allowlist {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// AllowlistBypasses returns how many events were skipped due to the
// allowlist (observability for "why is my health checker not showing up").
func (c *Correlator) AllowlistBypasses() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.allowlistBypasses
}

// ── v1.2.0 detection tuning ──────────────────────────────────────────────

// ScorerTuning returns the active detection tuning (factor weights, cadence
// band, proxy-hop threshold).
func (c *Correlator) ScorerTuning() Tuning { return c.scorer.Tuning() }

// SetTuning replaces the active detection tuning. Invalid tunings are
// rejected; changes apply to subsequent events (historical scores are not
// retroactively recomputed — evidence bundles are immutable).
func (c *Correlator) SetTuning(t Tuning) error {
	if err := t.Validate(); err != nil {
		return err
	}
	c.scorer.SetTuning(t)
	return nil
}

// Window returns the sliding correlation window.
func (c *Correlator) Window() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.window
}

// SetWindow sets the sliding correlation window (used by the correlation
// graph to scope "active/recent" clusters).
func (c *Correlator) SetWindow(d time.Duration) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	c.window = d
	c.mu.Unlock()
}

// GraphSession is the per-actor correlation data the Enterprise dashboard
// graph renders: hit counts per proxy IP and per target route, honeypot
// trap hits, and canary confirmation.
type GraphSession struct {
	Actor   model.Actor
	IPHits  map[string]int // source IP → request count
	Targets map[string]int // route pattern → probe count
	Traps   int            // honeypot-sourced observations
	Canary  bool           // canary-confirmed
}

// CorrelationGraph returns correlation data for every session seen within
// window (highest scores first, capped at 100 actors). Sessions with
// future-dated timestamps (synthetic logs) count as recent.
func (c *Correlator) CorrelationGraph(window time.Duration) []GraphSession {
	c.mu.Lock()
	defer c.mu.Unlock()

	sessions := make([]*Session, 0, len(c.sessions))
	for _, s := range c.sessions {
		sessions = append(sessions, s)
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Score != sessions[j].Score {
			return sessions[i].Score > sessions[j].Score
		}
		return sessions[i].LastSeen.After(sessions[j].LastSeen)
	})

	cutoff := time.Now().UTC().Add(-window)
	out := make([]GraphSession, 0, len(sessions))
	for _, s := range sessions {
		if len(out) >= 100 {
			break
		}
		if s.LastSeen.Before(cutoff) {
			continue // stale cluster
		}
		gs := GraphSession{
			Actor:   s.snapshot(),
			IPHits:  make(map[string]int),
			Targets: make(map[string]int),
			Canary:  s.Confirmed,
		}
		for _, e := range s.Events {
			if e.SourceIP != "" {
				gs.IPHits[e.SourceIP]++
			}
			gs.Targets[RoutePattern(e.Path)]++
			if e.Source == model.SourceHoneypot {
				gs.Traps++
			}
		}
		out = append(out, gs)
	}
	return out
}

// CanaryAlerts returns the number of honeypot canary confirmations seen.
func (c *Correlator) CanaryAlerts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canaryAlerts
}

// SetStatus forces the live session's status (manual reactor override). It
// returns false when no live session exists for the key; the cold store is
// updated separately by the reactor.
func (c *Correlator) SetStatus(key, status string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sessions[key]
	if !ok {
		return false
	}
	s.Status = status
	return true
}

// Threshold reports the current detection threshold.
func (c *Correlator) Threshold() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.threshold
}

// SetThreshold updates the detection threshold at runtime.
func (c *Correlator) SetThreshold(n int) {
	if n < 0 {
		n = 0
	}
	if n > 100 {
		n = 100
	}
	c.mu.Lock()
	c.threshold = n
	c.mu.Unlock()
}

// Ingest normalizes one event into its ActorSession, scores it, persists the
// actor, and fires detection + evidence export when the threshold is crossed.
// Events from allowlisted (trusted internal) IPs bypass correlation entirely.
//
// Red-team suppression (v1.3.0): an active bypass_all rule matching the event
// skips correlation completely; an active mute_alerts rule keeps full
// correlation/scoring/evidence but marks the event and latches the session as
// suppressed (the fanout mutes SIEM forwarding and notifications).
func (c *Correlator) Ingest(e model.RequestEvent) {
	if c.IsAllowlisted(e.SourceIP) {
		c.mu.Lock()
		c.allowlistBypasses++
		c.mu.Unlock()
		return
	}
	if e.ID == "" {
		e.ID = model.NewID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}

	c.mu.Lock()
	if rule := c.activeSuppressionLocked(e, e.Timestamp); rule != nil {
		if rule.Mode == model.SuppressionBypassAll {
			c.suppressionBypasses++
			c.mu.Unlock()
			return
		}
		e.Suppressed = true
		e.SuppressionLabel = rule.Label
	}
	key := ActorKey(e)
	sess, exists := c.sessions[key]
	if !exists {
		sess = newSession(key, e.Timestamp)
		c.sessions[key] = sess
	}
	if e.Suppressed {
		sess.Suppressed = true
		sess.SuppressionLabel = e.SuppressionLabel
	}
	sess.record(e)
	c.scorer.Evaluate(sess, e)

	// Persist to both tiers: cold store + hot sliding-window cache.
	if c.store != nil {
		snap := sess.snapshot()
		_ = c.store.UpsertActor(&snap)
		_ = c.store.AddEvent(key, e)
		c.store.RecordIP(key, e.SourceIP, e.Timestamp)
	}

	det := c.fireIfCrossedLocked(sess, false, "threshold")
	c.mu.Unlock()

	if det != nil && c.onDetection != nil {
		c.onDetection(*det)
	}
}

// fireIfCrossedLocked exports the forensic bundle and builds a Detection when
// the session has crossed the threshold and not been exported yet. force
// bypasses the threshold and exported checks (canary confirmation always
// captures a fresh bundle). Caller holds mu.
func (c *Correlator) fireIfCrossedLocked(sess *Session, force bool, reason string) *model.Detection {
	if !force && (sess.Score < c.threshold || sess.Exported) {
		return nil
	}
	sess.Exported = true
	bundleID, bundleSHA := "", ""
	if c.exporter != nil {
		if b, err := c.exporter.Export(sess, c.threshold); err == nil {
			bundleID, bundleSHA = b.BundleID, b.SHA256
		} else {
			c.logf("correlator: bundle export failed: %v", err)
		}
	}
	det := &model.Detection{
		ActorKey:  sess.Key,
		Score:     sess.Score,
		Status:    sess.Status,
		IPs:       sess.ipList(),
		Factors:   append([]model.ScoreFactor{}, sess.Factors...),
		BundleID:  bundleID,
		BundleSHA: bundleSHA,
		Confirmed: sess.Confirmed,
		Timestamp: time.Now().UTC(),
		// Suppression provenance travels with the detection so the fanout
		// can mute SIEM forwarding and notifications (authorized drills).
		Suppressed:       sess.Suppressed,
		SuppressionLabel: sess.SuppressionLabel,
	}
	c.logf("correlator: actor %s… %s (score=%d bundle=%s)",
		trunc(sess.Key, 12), reason, sess.Score, trunc(bundleID, 12))
	return det
}

// sessionByIPLocked returns the live session already containing ip, if any.
// Caller holds mu.
func (c *Correlator) sessionByIPLocked(ip string) (*Session, bool) {
	if ip == "" {
		return nil, false
	}
	for _, s := range c.sessions {
		if _, ok := s.IPs[ip]; ok {
			return s, true
		}
	}
	return nil, false
}

// sessionForIPLocked returns the live session matching ip, creating a
// synthetic fingerprint session when the IP was never observed in the logs.
// Caller holds mu.
func (c *Correlator) sessionForIPLocked(ip, userAgent, path string, at time.Time) *Session {
	if sess, ok := c.sessionByIPLocked(ip); ok {
		return sess
	}
	synth := model.RequestEvent{
		Source:    model.SourceHoneypot,
		SourceIP:  ip,
		UserAgent: userAgent,
		Path:      path,
		Timestamp: at,
	}
	key := ActorKey(synth)
	if s, ok := c.sessions[key]; ok {
		return s
	}
	s := newSession(key, at)
	c.sessions[key] = s
	return s
}

// AttachHoneypotEvent records live telemetry observed by the honeypot onto the
// session matching the source IP. The observation is scored and persisted
// like any log-derived event, and can fire the detection pipeline.
//
// When the IP is not (yet) attached to any session, the lookup is retried
// once after honeypotLinkRetry: the corresponding access log line is usually
// still inside the tailer's buffer, and linking to the real actor (instead of
// forking a synthetic one) keeps the radar free of phantom telemetry actors.
func (c *Correlator) AttachHoneypotEvent(ip, userAgent, method, path string, at time.Time) {
	if ip == "" && userAgent == "" && path == "" {
		return
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	c.mu.Lock()
	_, linked := c.sessionByIPLocked(ip)
	c.mu.Unlock()
	if linked {
		c.attachTelemetry(ip, userAgent, method, path, at)
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		// Exponential backoff (1x, 2x, 4x the base retry): the matching log
		// line may still be in the tailer's buffer, or the tailer may not
		// have opened the file yet (directory rescan is every 2s). After the
		// final attempt the synthetic-session fallback applies.
		for attempt := 0; attempt < 3; attempt++ {
			time.Sleep(honeypotLinkRetry * (1 << uint(attempt)))
			c.mu.Lock()
			_, linked := c.sessionByIPLocked(ip)
			c.mu.Unlock()
			if linked {
				break
			}
		}
		c.attachTelemetry(ip, userAgent, method, path, at)
	}()
}

// attachTelemetry performs the actual session attach + scoring for one
// honeypot observation (creating a synthetic session only as a last resort).
func (c *Correlator) attachTelemetry(ip, userAgent, method, path string, at time.Time) {
	c.mu.Lock()
	sess := c.sessionForIPLocked(ip, userAgent, path, at)
	e := model.RequestEvent{
		ID:        model.NewID(),
		Source:    model.SourceHoneypot,
		SourceIP:  ip,
		UserAgent: userAgent,
		Method:    method,
		Path:      path,
		Timestamp: at,
	}
	sess.record(e)
	c.scorer.Evaluate(sess, e)
	if c.store != nil {
		snap := sess.snapshot()
		_ = c.store.UpsertActor(&snap)
		_ = c.store.AddEvent(sess.Key, e)
		c.store.RecordIP(sess.Key, ip, at)
	}
	det := c.fireIfCrossedLocked(sess, false, "threshold")
	c.mu.Unlock()

	if det != nil && c.onDetection != nil {
		c.onDetection(*det)
	}
}

// Wait blocks until all deferred honeypot-telemetry attaches have completed
// (called during graceful shutdown).
func (c *Correlator) Wait() {
	c.wg.Wait()
}

// ConfirmCanary applies the +100 Instant Confirmation for a honeypot canary
// hit. It locates the session by source IP (falling back to a synthetic
// fingerprint session when the IP was never observed in the logs), records
// the canary observation on the session timeline, increments the persisted
// canary alert counter, and always captures a fresh forensic bundle.
func (c *Correlator) ConfirmCanary(ip, userAgent, path, detail string) *model.Detection {
	if ip == "" && userAgent == "" && path == "" {
		return nil
	}
	// Canary accuracy beats latency: if the IP is not attached to a session
	// yet, the matching access log line is probably still in the tailer's
	// buffer — wait briefly so the confirmation links to the real actor.
	c.mu.Lock()
	_, linked := c.sessionByIPLocked(ip)
	c.mu.Unlock()
	if !linked {
		time.Sleep(honeypotLinkRetry)
	}

	now := time.Now().UTC()
	c.mu.Lock()

	// Red-team suppression applies to canaries too: bypass_all means the
	// drill explicitly excludes canary confirmation; mute_alerts keeps the
	// confirmation but marks the actor so the alert stays muted.
	var suppressed bool
	var suppressionLabel string
	if rule := c.activeSuppressionLocked(model.RequestEvent{SourceIP: ip, Timestamp: now}, now); rule != nil {
		switch rule.Mode {
		case model.SuppressionBypassAll:
			c.mu.Unlock()
			return nil
		case model.SuppressionMuteAlerts:
			suppressed = true
			suppressionLabel = rule.Label
		}
	}

	sess := c.sessionForIPLocked(ip, userAgent, path, now)
	if suppressed {
		sess.Suppressed = true
		sess.SuppressionLabel = suppressionLabel
	}

	// Record the canary observation so it appears on the forensic timeline.
	synth := model.RequestEvent{
		ID:               model.NewID(),
		Source:           model.SourceHoneypot,
		SourceIP:         ip,
		UserAgent:        userAgent,
		Path:             path,
		Timestamp:        now,
		Suppressed:       suppressed,
		SuppressionLabel: suppressionLabel,
	}
	sess.record(synth)

	c.scorer.Confirm(sess, detail, now)

	c.canaryAlerts++
	if c.store != nil {
		snap := sess.snapshot()
		_ = c.store.UpsertActor(&snap)
		_ = c.store.AddEvent(sess.Key, synth)
		if ip != "" {
			c.store.RecordIP(sess.Key, ip, now)
		}
		_ = c.store.SetSetting("canary_alerts", strconv.Itoa(c.canaryAlerts))
	}

	// force=true: a canary confirmation always captures a FRESH bundle — the
	// forensic snapshot of the confirmed state. Bundles are append-only.
	det := c.fireIfCrossedLocked(sess, true, "canary confirmed")
	c.mu.Unlock()

	if det != nil && c.onDetection != nil {
		c.onDetection(*det)
	}
	return det
}

// Session returns a snapshot of one session by actor key.
func (c *Correlator) Session(key string) (model.Actor, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sessions[key]
	if !ok {
		if c.store != nil {
			if a, ok := c.store.GetActor(key); ok {
				return *a, true
			}
		}
		return model.Actor{}, false
	}
	return s.snapshot(), true
}

// ListSessions returns snapshots of every live session, highest score first.
func (c *Correlator) ListSessions() []model.Actor {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]model.Actor, 0, len(c.sessions))
	for _, s := range c.sessions {
		out = append(out, s.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

// BundleExporter writes immutable, SHA-256 hashed forensic evidence bundles to
// EXPORT_DIR and persists them in the cold store. Bundles are append-only.
type BundleExporter struct {
	Dir   string
	Store store.StateStore
}

// Export assembles the evidence bundle for a session, hashes it, writes it to
// disk (mode 0600) and saves it in the store.
func (b *BundleExporter) Export(sess *Session, threshold int) (*model.EvidenceBundle, error) {
	bundle := &model.EvidenceBundle{
		BundleID:    model.NewID(),
		ActorKey:    sess.Key,
		GeneratedAt: time.Now().UTC(),
		Score:       sess.Score,
		Threshold:   threshold,
		Status:      sess.Status,
		IPs:         sess.ipList(),
		Factors:     append([]model.ScoreFactor{}, sess.Factors...),
		Events:      append([]model.RequestEvent{}, sess.Events...),
		// Forensic provenance: why external alerts stayed silent.
		Suppressed:       sess.Suppressed,
		SuppressionLabel: sess.SuppressionLabel,
	}
	for _, ev := range bundle.Events {
		if ev.Raw != "" {
			bundle.LogLines = append(bundle.LogLines, ev.Raw)
		}
	}

	// Canonical hash: marshal with SHA256 empty, then embed the digest.
	canonical, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("correlator: marshal bundle: %w", err)
	}
	sum := sha256.Sum256(canonical)
	bundle.SHA256 = hex.EncodeToString(sum[:])

	if b.Dir != "" {
		if err := os.MkdirAll(b.Dir, 0o755); err != nil {
			return nil, fmt.Errorf("correlator: mkdir export dir: %w", err)
		}
		name := fmt.Sprintf("mg_bundle_%s_%d.json", trunc(sess.Key, 12), bundle.GeneratedAt.UnixNano())
		data, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("correlator: indent bundle: %w", err)
		}
		if err := os.WriteFile(filepath.Join(b.Dir, name), data, 0o600); err != nil {
			return nil, fmt.Errorf("correlator: write bundle: %w", err)
		}
	}
	if b.Store != nil {
		_ = b.Store.SaveBundle(bundle)
	}
	return bundle, nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
