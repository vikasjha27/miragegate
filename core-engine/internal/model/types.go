// Package model defines the shared data types exchanged between the
// MirageGate core-engine packages (ingestor, store, correlator, reactor, api).
//
// It deliberately depends on nothing but the standard library so every layer
// can import it without creating cycles.
package model

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Log source identifiers recorded on every RequestEvent.
const (
	SourceNginx    = "nginx"
	SourceCaddy    = "caddy"
	SourceEnvoy    = "envoy"
	SourceTraefik  = "traefik"
	SourceHoneypot = "honeypot"
)

// Actor lifecycle statuses.
const (
	StatusObserved = "observed"
	StatusBlocked  = "blocked"
	StatusHoneypot = "honeypotted"
)

// Suppression modes for red-team suppression rules (v1.3.0).
const (
	// SuppressionMuteAlerts keeps full correlation/scoring/evidence but
	// marks the actor suppressed and mutes external SIEM forwarding and
	// notifications.
	SuppressionMuteAlerts = "mute_alerts"
	// SuppressionBypassAll skips correlation and enforcement entirely for
	// matching traffic (like the allowlist, but time-bound).
	SuppressionBypassAll = "bypass_all"
)

// SuppressionRule is a time-bound or scoped authorized-red-team suppression
// window. Matching is OR-ed across scope: an event matches when its source IP
// falls inside any CIDRList entry OR its X-Mirage-RedTeam header equals
// HeaderSecret (the latter covers rotating-proxy red teams).
type SuppressionRule struct {
	ID           string     `json:"id"`
	Label        string     `json:"label"`
	Enabled      bool       `json:"enabled"`
	Mode         string     `json:"mode"` // mute_alerts | bypass_all
	CIDRList     string     `json:"cidr_list"`
	HeaderSecret string     `json:"-"` // shared secret; masked in API responses
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// SuppressionActive reports whether the rule is enabled and not expired at
// the given time.
func (r *SuppressionRule) SuppressionActive(now time.Time) bool {
	if !r.Enabled {
		return false
	}
	return r.ExpiresAt == nil || r.ExpiresAt.After(now)
}

// RequestEvent is the normalized representation of one access-log line,
// regardless of which proxy emitted it.
type RequestEvent struct {
	ID         string            `json:"id"`
	Timestamp  time.Time         `json:"timestamp"`
	Source     string            `json:"source"`
	SourceIP   string            `json:"source_ip"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	Query      string            `json:"query,omitempty"`
	StatusCode int               `json:"status_code,omitempty"`
	UserAgent  string            `json:"user_agent,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	// HeaderOrder lists header names lowercased in wire-appearance order.
	// It feeds Normalized_Header_Order in the ActorKey fingerprint and is
	// optional (parsers fall back to sorted order when unavailable).
	HeaderOrder []string `json:"header_order,omitempty"`
	Body        string   `json:"body,omitempty"`
	TLSHint     string   `json:"tls_hint,omitempty"`
	ASN         string   `json:"asn,omitempty"`
	Raw         string   `json:"raw,omitempty"`
	// Suppressed marks events matched by an active mute_alerts suppression
	// rule (authorized red-team traffic). The label is the rule's name.
	Suppressed       bool   `json:"suppressed,omitempty"`
	SuppressionLabel string `json:"suppression_label,omitempty"`
}

// ScoreFactor is one awarded behavioral-scoring factor.
type ScoreFactor struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Points int       `json:"points"`
	Detail string    `json:"detail,omitempty"`
	At     time.Time `json:"at"`
}

// Actor is the persisted (cold-tier) view of a correlated actor session.
type Actor struct {
	Key        string        `json:"key"`
	FirstSeen  time.Time     `json:"first_seen"`
	LastSeen   time.Time     `json:"last_seen"`
	Score      int           `json:"score"`
	Status     string        `json:"status"`
	IPs        []string      `json:"ips"`
	EventCount int           `json:"event_count"`
	Confirmed  bool          `json:"confirmed"`
	Factors    []ScoreFactor `json:"factors,omitempty"`
	// Suppressed flags actors whose traffic matched an active red-team
	// suppression rule — the dashboard shows why no alert fired.
	Suppressed       bool   `json:"suppressed,omitempty"`
	SuppressionLabel string `json:"suppression_label,omitempty"`
}

// EvidenceBundle is the immutable forensic artifact produced when an actor
// crosses the detection threshold. SHA256 is computed over the canonical JSON
// encoding of the bundle with SHA256 left empty, then stored alongside.
type EvidenceBundle struct {
	BundleID    string         `json:"bundle_id"`
	ActorKey    string         `json:"actor_key"`
	GeneratedAt time.Time      `json:"generated_at"`
	Score       int            `json:"score"`
	Threshold   int            `json:"threshold"`
	Status      string         `json:"status"`
	IPs         []string       `json:"ips"`
	Factors     []ScoreFactor  `json:"factors"`
	Events      []RequestEvent `json:"events"`
	// LogLines carries the raw access-log lines (WARC-style capture) so the
	// bundle can be replayed against any log tooling.
	LogLines []string `json:"log_lines,omitempty"`
	SHA256   string   `json:"sha256"`
	// Suppression provenance: why external alerts stayed silent for this
	// actor (empty when no suppression rule matched).
	Suppressed       bool   `json:"suppressed,omitempty"`
	SuppressionLabel string `json:"suppression_label,omitempty"`
}

// Detection is the payload the correlator hands to the reactor (and webhooks)
// when a session crosses the threshold or a canary confirms an actor.
type Detection struct {
	ActorKey  string        `json:"actor_key"`
	Score     int           `json:"score"`
	Status    string        `json:"status"`
	IPs       []string      `json:"ips"`
	Factors   []ScoreFactor `json:"factors"`
	BundleID  string        `json:"bundle_id,omitempty"`
	BundleSHA string        `json:"bundle_sha256,omitempty"`
	Confirmed bool          `json:"confirmed"`
	Timestamp time.Time     `json:"timestamp"`
	// Suppressed: the actor matched an active mute_alerts suppression rule
	// (authorized red-team drill). Internal recording still happened; the
	// fanout mutes SIEM forwarding and notifications.
	Suppressed       bool   `json:"suppressed,omitempty"`
	SuppressionLabel string `json:"suppression_label,omitempty"`
}

// UserRecord is a built-in local auth user. PasswordHash is a bcrypt digest;
// it never leaves the store layer in API responses.
type UserRecord struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// APIKeyRecord is a programmatic API key. Only the SHA-256 hash of the key
// and a display prefix are persisted; the plaintext is shown exactly once at
// creation time.
type APIKeyRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	KeyHash    string     `json:"-"`
	KeyPrefix  string     `json:"key_prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Revoked    bool       `json:"revoked"`
}

// NewID returns a random 128-bit hex identifier.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand.Read never fails on supported platforms; fall back to
		// a time-seeded value so ingestion can never stall.
		now := time.Now().UnixNano()
		return hex.EncodeToString([]byte{
			byte(now), byte(now >> 8), byte(now >> 16), byte(now >> 24),
			byte(now >> 32), byte(now >> 40), byte(now >> 48), byte(now >> 56),
			0, 0, 0, 0, 0, 0, 0, 0,
		})
	}
	return hex.EncodeToString(b[:])
}
