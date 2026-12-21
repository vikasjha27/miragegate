package correlator

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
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
	FactorCanary   = "instant_confirmation"      // +100 (clamps to 100)
)

// Scoring constants from the architecture document.
const (
	PointsCadence  = 25
	PointsMutation = 30
	PointsVelocity = 20
	PointsRecon    = 15
	PointsCanary   = 100

	CadenceMinGap = 2 * time.Second
	CadenceMaxGap = 15 * time.Second

	VelocityWindow = 5 * time.Minute
	VelocityMinIPs = 3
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

// Scorer evaluates a session against the behavioral factors. All session
// mutation happens under the caller's lock (the Correlator holds it).
type Scorer struct{}

// NewScorer returns the default scorer configuration.
func NewScorer() *Scorer { return &Scorer{} }

// Evaluate applies every factor check to the session for one event and
// returns the factors newly awarded by this event (nil when nothing new).
func (s *Scorer) Evaluate(sess *Session, e model.RequestEvent) []model.ScoreFactor {
	var awarded []model.ScoreFactor
	now := e.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Mutation grouping is per exact route pattern ("same route/parameter"),
	// which is finer than the campaign-level fingerprint cluster.
	routeKey := RoutePattern(e.Path)
	payload := e.Query + " " + e.Path + " " + e.Body

	// ── +15 Recon & Schema Harvesting ─────────────────────────────────
	if isReconPath(e.Path) {
		sess.reconHits[strings.ToLower(e.Path)] = true
		if f := s.award(sess, FactorRecon, "Recon & Schema Harvesting", PointsRecon,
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
			if f := s.award(sess, FactorMutation, "Adaptive Payload Mutation", PointsMutation, detail, now); f != nil {
				awarded = append(awarded, *f)
			}
		}
	}

	// ── +25 LLM Inference Cadence ─────────────────────────────────────
	if IsLLMRoute(e.Path) {
		ph := payloadFingerprint(e)
		if sess.lastLLM != nil {
			gap := now.Sub(sess.lastLLM.ts)
			if gap >= CadenceMinGap && gap <= CadenceMaxGap && ph != sess.lastLLM.hash {
				detail := fmt.Sprintf("probe → %s pause → mutated payload loop on %s",
					gap.Truncate(time.Millisecond), routeKey)
				if f := s.award(sess, FactorCadence, "LLM Inference Cadence", PointsCadence, detail, now); f != nil {
					awarded = append(awarded, *f)
				}
			}
		}
		sess.lastLLM = &llmHit{ts: now, hash: ph}
	}

	// ── +20 Proxy Hopping Velocity ────────────────────────────────────
	sess.pruneIPs(now, VelocityWindow)
	if e.SourceIP != "" {
		sess.IPs[e.SourceIP] = now
	}
	if len(sess.IPs) >= VelocityMinIPs {
		detail := fmt.Sprintf("%d distinct IPs sharing one ActorKey within %s",
			len(sess.IPs), VelocityWindow)
		if f := s.award(sess, FactorVelocity, "Proxy Hopping Velocity", PointsVelocity, detail, now); f != nil {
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
