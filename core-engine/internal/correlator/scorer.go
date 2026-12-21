package correlator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// Factor IDs awarded by the behavioral scorer. Each factor is awarded at most
// once per session; the score is clamped to 0–100.
const (
	FactorCadence  = "llm_inference_cadence"     // +25
	FactorMutation = "adaptive_payload_mutation" // +30
	FactorVelocity = "proxy_hopping_velocity"    // +20
	FactorRecon    = "recon_schema_harvesting"   // +15
	FactorStealth  = "stealth_mismatch"          // +15 (v1.3.0 anti-ARTEX evasion)
	FactorCanary   = "instant_confirmation"      // +100 (clamps to 100)
)

// Scoring constants from the architecture document.
const (
	PointsCadence  = 25
	PointsMutation = 30
	PointsVelocity = 20
	PointsRecon    = 15
	PointsStealth  = 15
	PointsCanary   = 100

	CadenceMinGap = 2 * time.Second
	CadenceMaxGap = 15 * time.Second

	VelocityWindow = 5 * time.Minute
	VelocityMinIPs = 3

	// modernBrowserMinMajor is the Chrome/Firefox major version considered
	// "modern" — those browsers ALWAYS send Sec-Fetch-* and Accept-Language,
	// so their absence is a headless/bot masquerade signal.
	modernBrowserMinMajor = 90
)

// ExploitClass enumerates the adaptive payload mutation classes.
type ExploitClass string

const (
	ClassSQLi      ExploitClass = "sqli"
	ClassSSTI      ExploitClass = "ssti"
	ClassSSRF      ExploitClass = "ssrf"
	ClassTraversal ExploitClass = "traversal"
)

// Payload signature tables. These are defensive detection signatures only.
var (
	sigSQLi = regexp.MustCompile(`(?i)(` +
		`union(\s|%09|\+|%20)+select` +
		`|or(\s|\+|%20)+1(\s|\+|%20)*=(\s|\+|%20)*1` +
		`|(%27|%22|['"])(\s|\+|%20)*(or|and)(\s|\+|%20)*(%27|%22|['"])` +
		`|sleep(\s|%20)*\(` +
		`|benchmark(\s|%20)*\(` +
		`|extractvalue(\s|%20)*\(` +
		`|updatexml(\s|%20)*\(` +
		`|drop(\s|%20)+table` +
		`|insert(\s|%20)+into` +
		`|;\s*--)`)

	sigSSTI = regexp.MustCompile(`(?i)(` +
		`\{\{.{0,200}?\}\}` +
		`|\$\{.{0,200}?\}` +
		`|<%.{0,200}?%>` +
		`|#\{.{0,200}?\}` +
		`|__class__|__init__|__globals__|__subclasses__` +
		`|\blipsum\b)`)

	sigSSRF = regexp.MustCompile(`(?i)(` +
		`169\.254\.169\.254|169\.254\.170\.2` +
		`|metadata\.google\.internal|metadata\.azure\.com` +
		`|latest/meta-data` +
		`|file://|gopher://|dict://|ftp://` +
		`|\blocalhost\b|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|::1\b)`)

	sigTraversal = regexp.MustCompile(`(?i)(` +
		`\.\./|\.\.\\|%2e%2e` +
		`|/etc/passwd|/etc/shadow|/proc/self` +
		`|\.ssh/|\.aws/credentials` +
		`|win\.ini|boot\.ini` +
		`|php://|zip://|phar://|data://)`)
)

// ClassifyPayloads returns the exploit classes present in a payload string.
// Payloads are matched both raw and percent-decoded, so URL-encoded attack
// queries (%27+OR+%27, %7B%7B7*7%7D%7D, ..%2F..%2F) are classified too.
func ClassifyPayloads(payload string) []ExploitClass {
	candidates := []string{payload}
	if dec, err := url.PathUnescape(payload); err == nil && dec != payload {
		candidates = append(candidates, dec)
	}
	matches := func(re *regexp.Regexp) bool {
		for _, c := range candidates {
			if re.MatchString(c) {
				return true
			}
		}
		return false
	}
	var out []ExploitClass
	if matches(sigSQLi) {
		out = append(out, ClassSQLi)
	}
	if matches(sigSSTI) {
		out = append(out, ClassSSTI)
	}
	if matches(sigSSRF) {
		out = append(out, ClassSSRF)
	}
	if matches(sigTraversal) {
		out = append(out, ClassTraversal)
	}
	return out
}

// llmRouteFragments identify LLM-inference-style routes.
var llmRouteFragments = []string{
	"chat/completions", "completions", "/chat", "/generate", "inference",
	"/infer", "/predict", "embeddings", "/messages", "/responses", "/complete",
	"/invoke", "/rerank", "/ollama",
}

// IsLLMRoute reports whether a clustered path looks like an LLM inference
// endpoint (the primary target class of ARTEX-style automated attacks).
func IsLLMRoute(cluster string) bool {
	c := strings.ToLower(cluster)
	for _, f := range llmRouteFragments {
		if strings.Contains(c, strings.ToLower(f)) {
			return true
		}
	}
	return false
}

// reconPrefixes are the schema-harvesting probes that award +15.
var reconPrefixes = []string{
	"/.env", "/.git/config", "/.git/head", "/swagger.json", "/openapi.json",
	"/graphql", "/actuator", "/api-docs", "/v2/api-docs", "/v3/api-docs",
	"/.aws/credentials", "/.dockerenv", "/server-status",
}

func isReconPath(path string) bool {
	candidates := []string{strings.ToLower(path)}
	if dec, err := url.PathUnescape(path); err == nil && dec != path {
		candidates = append(candidates, strings.ToLower(dec))
	}
	for _, c := range candidates {
		for _, r := range reconPrefixes {
			if strings.HasPrefix(c, r) {
				return true
			}
		}
	}
	return false
}

// payloadFingerprint hashes the mutable parts of a request (path, query, body)
// so cadence can tell "same probe repeated" from "mutated payload loop".
func payloadFingerprint(e model.RequestEvent) string {
	sum := sha256.Sum256([]byte(e.Method + " " + e.Path + "?" + e.Query + " " + e.Body))
	return hex.EncodeToString(sum[:8])
}

// ── v1.3.0 stealth / redirector anomaly detection ────────────────────────

var (
	chromeMajorRe  = regexp.MustCompile(`chrome/(\d{1,3})`)
	firefoxBuiltRe = regexp.MustCompile(`firefox/(\d{1,3})`)
)

// stealthMismatch reports anti-ARTEX-evasion signals (v1.3.0):
//
//  1. Browser masquerade — a MODERN Chrome/Firefox user agent (major ≥ 90)
//     without the standard browser headers those engines always send
//     (Sec-Fetch-Mode / Accept-Language): headless tooling and scripted
//     drivers faking a browser fingerprint.
//  2. Redirector relay — an X-Redirector-Target request header: traffic
//     relayed through redirector infrastructure to mask the true origin.
//
// Returns the human-readable reason and whether the event matches.
func stealthMismatch(e model.RequestEvent) (string, bool) {
	// Redirector relay headers win outright — they are unambiguous.
	if _, ok := e.Headers["x-redirector-target"]; ok {
		return "redirector relay header X-Redirector-Target present", true
	}

	ua := strings.ToLower(e.UserAgent)
	major := 0
	if m := chromeMajorRe.FindStringSubmatch(ua); m != nil {
		major, _ = strconv.Atoi(m[1])
	} else if m := firefoxBuiltRe.FindStringSubmatch(ua); m != nil {
		major, _ = strconv.Atoi(m[1])
	}
	if major < modernBrowserMinMajor {
		return "", false
	}

	_, hasFetch := e.Headers["sec-fetch-mode"]
	_, hasLang := e.Headers["accept-language"]
	if hasFetch && hasLang {
		return "", false
	}
	var missing []string
	if !hasFetch {
		missing = append(missing, "Sec-Fetch-Mode")
	}
	if !hasLang {
		missing = append(missing, "Accept-Language")
	}
	return fmt.Sprintf("modern browser UA (major %d) without %s",
		major, strings.Join(missing, "/")), true
}

// Tuning holds the operator-adjustable detection parameters (v1.2.0
// Detection & Tuning). Zero values mean "use the package defaults".
type Tuning struct {
	CadencePoints  int           // weight for LLM Inference Cadence (default 25)
	MutationPoints int           // weight for Adaptive Payload Mutation (default 30)
	VelocityPoints int           // weight for Proxy Hopping Velocity (default 20)
	ReconPoints    int           // weight for Recon & Schema Harvesting (default 15)
	StealthPoints  int           // weight for Stealth Browser / Redirector Mismatch (default 15)
	CadenceMinGap  time.Duration // lower bound of the inference cadence band (default 2s)
	CadenceMaxGap  time.Duration // upper bound of the cadence band (default 15s)
	VelocityMinIPs int           // distinct IPs within the velocity window (default 3)
}

// DefaultTuning returns the architecture-document defaults.
func DefaultTuning() Tuning {
	return Tuning{
		CadencePoints:  PointsCadence,
		MutationPoints: PointsMutation,
		VelocityPoints: PointsVelocity,
		ReconPoints:    PointsRecon,
		StealthPoints:  PointsStealth,
		CadenceMinGap:  CadenceMinGap,
		CadenceMaxGap:  CadenceMaxGap,
		VelocityMinIPs: VelocityMinIPs,
	}
}

// Validate enforces sane ranges for every tunable.
func (t Tuning) Validate() error {
	for name, v := range map[string]int{
		"weight_cadence":  t.CadencePoints,
		"weight_mutation": t.MutationPoints,
		"weight_velocity": t.VelocityPoints,
		"weight_recon":    t.ReconPoints,
		"weight_stealth":  t.StealthPoints,
	} {
		if v < 0 || v > 100 {
			return fmt.Errorf("%s must be 0–100 (got %d)", name, v)
		}
	}
	if t.CadenceMinGap < time.Second {
		return fmt.Errorf("llm_cadence_min_sec must be >= 1 (got %s)", t.CadenceMinGap)
	}
	if t.CadenceMaxGap > time.Hour {
		return fmt.Errorf("llm_cadence_max_sec must be <= 3600 (got %s)", t.CadenceMaxGap)
	}
	if t.CadenceMinGap >= t.CadenceMaxGap {
		return fmt.Errorf("cadence min gap (%s) must be < max gap (%s)",
			t.CadenceMinGap, t.CadenceMaxGap)
	}
	if t.VelocityMinIPs < 2 || t.VelocityMinIPs > 1000 {
		return fmt.Errorf("proxy_hop_count must be 2–1000 (got %d)", t.VelocityMinIPs)
	}
	return nil
}

// Scorer evaluates a session against the behavioral factors. All session
// mutation happens under the caller's lock (the Correlator holds it); the
// tuning config is separately guarded so operators can retune live.
type Scorer struct {
	mu  sync.RWMutex
	cfg Tuning
}

// NewScorer returns the default scorer configuration.
func NewScorer() *Scorer { return &Scorer{cfg: DefaultTuning()} }

// Tuning returns the active detection tuning.
func (s *Scorer) Tuning() Tuning {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// SetTuning replaces the active detection tuning.
func (s *Scorer) SetTuning(t Tuning) {
	s.mu.Lock()
	s.cfg = t
	s.mu.Unlock()
}

// Evaluate applies every factor check to the session for one event and
// returns the factors newly awarded by this event (nil when nothing new).
func (s *Scorer) Evaluate(sess *Session, e model.RequestEvent) []model.ScoreFactor {
	var awarded []model.ScoreFactor
	cfg := s.Tuning()
	now := e.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Mutation grouping is per exact route pattern ("same route/parameter"),
	// which is finer than the campaign-level fingerprint cluster.
	routeKey := RoutePattern(e.Path)
	payload := e.Query + " " + e.Path + " " + e.Body

	// ── Recon & Schema Harvesting ──────────────────────────────────────
	if isReconPath(e.Path) {
		sess.reconHits[strings.ToLower(e.Path)] = true
		if f := s.award(sess, FactorRecon, "Recon & Schema Harvesting", cfg.ReconPoints,
			fmt.Sprintf("probed %d schema-harvest targets (latest: %s)", len(sess.reconHits), e.Path), now); f != nil {
			awarded = append(awarded, *f)
		}
	}

	// ── +30 Adaptive Payload Mutation ─────────────────────────────────
	if classes := ClassifyPayloads(payload); len(classes) > 0 {
		m := sess.mutClasses[routeKey]
		if m == nil {
			m = make(map[ExploitClass]bool)
			sess.mutClasses[routeKey] = m
		}
		for _, c := range classes {
			m[c] = true
		}
		v := sess.mutValues[routeKey]
		if v == nil {
			v = make(map[string]bool)
			sess.mutValues[routeKey] = v
		}
		v[payloadFingerprint(e)] = true

		if len(m) >= 2 || len(v) >= 3 {
			detail := fmt.Sprintf("escalating exploit classes %v on %s", sortedClasses(m), routeKey)
			if f := s.award(sess, FactorMutation, "Adaptive Payload Mutation", cfg.MutationPoints, detail, now); f != nil {
				awarded = append(awarded, *f)
			}
		}
	}

	// ── Stealth Browser / Redirector Mismatch (+15, v1.3.0) ───────────
	if reason, mismatch := stealthMismatch(e); mismatch {
		if f := s.award(sess, FactorStealth, "Stealth Browser / Redirector Mismatch",
			cfg.StealthPoints, reason, now); f != nil {
			awarded = append(awarded, *f)
		}
	}

	// ── LLM Inference Cadence ─────────────────────────────────────────
	if IsLLMRoute(e.Path) {
		ph := payloadFingerprint(e)
		if sess.lastLLM != nil {
			gap := now.Sub(sess.lastLLM.ts)
			if gap >= cfg.CadenceMinGap && gap <= cfg.CadenceMaxGap && ph != sess.lastLLM.hash {
				detail := fmt.Sprintf("probe → %s pause → mutated payload loop on %s",
					gap.Truncate(time.Millisecond), routeKey)
				if f := s.award(sess, FactorCadence, "LLM Inference Cadence", cfg.CadencePoints, detail, now); f != nil {
					awarded = append(awarded, *f)
				}
			}
		}
		sess.lastLLM = &llmHit{ts: now, hash: ph}
	}

	// ── Proxy Hopping Velocity ────────────────────────────────────────
	sess.pruneIPs(now, VelocityWindow)
	if e.SourceIP != "" {
		sess.IPs[e.SourceIP] = now
	}
	if len(sess.IPs) >= cfg.VelocityMinIPs {
		detail := fmt.Sprintf("%d distinct IPs sharing one ActorKey within %s (threshold %d)",
			len(sess.IPs), VelocityWindow, cfg.VelocityMinIPs)
		if f := s.award(sess, FactorVelocity, "Proxy Hopping Velocity", cfg.VelocityPoints, detail, now); f != nil {
			awarded = append(awarded, *f)
		}
	}

	return awarded
}

// Confirm applies the +100 Instant Confirmation factor (canary credential or
// callback hit reported by the honeypot) and clamps the score to 100.
func (s *Scorer) Confirm(sess *Session, detail string, at time.Time) *model.ScoreFactor {
	if detail == "" {
		detail = "canary credential/callback hit from honeypot"
	}
	if f := s.award(sess, FactorCanary, "Instant Confirmation", PointsCanary, detail, at); f != nil {
		sess.Confirmed = true
		sess.Score = 100 // instant confirmation clamps to the top of the scale
		return f
	}
	sess.Confirmed = true
	return nil
}

// award records a factor once per session and updates the (clamped) score.
// It returns nil when the factor was already awarded.
func (s *Scorer) award(sess *Session, id, name string, points int, detail string, at time.Time) *model.ScoreFactor {
	if sess.factorSet[id] {
		return nil
	}
	sess.factorSet[id] = true
	f := model.ScoreFactor{ID: id, Name: name, Points: points, Detail: detail, At: at}
	sess.Factors = append(sess.Factors, f)
	sess.Score += points
	if sess.Score > 100 {
		sess.Score = 100
	}
	if sess.Score < 0 {
		sess.Score = 0
	}
	return &f
}

func sortedClasses(m map[ExploitClass]bool) []string {
	out := make([]string, 0, len(m))
	for c := range m {
		out = append(out, string(c))
	}
	sort.Strings(out)
	return out
}
