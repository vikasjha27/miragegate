package correlator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

// maxSessionEvents bounds the in-memory event ring per session so long-lived
// actors cannot grow the correlator without limit. The cold store keeps the
// full history for forensics.
const maxSessionEvents = 500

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
		Key:        s.Key,
		FirstSeen:  s.FirstSeen,
		LastSeen:   s.LastSeen,
		Score:      s.Score,
		Status:     s.Status,
		IPs:        s.ipList(),
		EventCount: s.EventCount,
		Confirmed:  s.Confirmed,
		Factors:    append([]model.ScoreFactor{}, s.Factors...),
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
	return c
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
func (c *Correlator) Ingest(e model.RequestEvent) {
	if e.ID == "" {
		e.ID = model.NewID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	key := ActorKey(e)

	c.mu.Lock()
	sess, exists := c.sessions[key]
	if !exists {
		sess = newSession(key, e.Timestamp)
		c.sessions[key] = sess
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
	}
	c.logf("correlator: actor %s… %s (score=%d bundle=%s)",
		trunc(sess.Key, 12), reason, sess.Score, trunc(bundleID, 12))
	return det
}

// sessionForIPLocked returns the live session matching ip, creating a
// synthetic fingerprint session when the IP was never observed in the logs.
// Caller holds mu.
func (c *Correlator) sessionForIPLocked(ip, userAgent, path string, at time.Time) *Session {
	if ip != "" {
		for _, s := range c.sessions {
			if _, ok := s.IPs[ip]; ok {
				return s
			}
		}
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
// session matching the source IP (creating a synthetic session when the IP is
// unknown). The observation is scored and persisted like any log-derived
// event, and can fire the detection pipeline.
func (c *Correlator) AttachHoneypotEvent(ip, userAgent, method, path string, at time.Time) {
	if ip == "" && userAgent == "" && path == "" {
		return
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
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

// ConfirmCanary applies the +100 Instant Confirmation for a honeypot canary
// hit. It locates the session by source IP (falling back to a synthetic
// fingerprint session when the IP was never observed in the logs), records
// the canary observation on the session timeline, increments the persisted
// canary alert counter, and always captures a fresh forensic bundle.
func (c *Correlator) ConfirmCanary(ip, userAgent, path, detail string) *model.Detection {
	if ip == "" && userAgent == "" && path == "" {
		return nil
	}
	now := time.Now().UTC()
	c.mu.Lock()
	sess := c.sessionForIPLocked(ip, userAgent, path, now)

	// Record the canary observation so it appears on the forensic timeline.
	synth := model.RequestEvent{
		ID:        model.NewID(),
		Source:    model.SourceHoneypot,
		SourceIP:  ip,
		UserAgent: userAgent,
		Path:      path,
		Timestamp: now,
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
