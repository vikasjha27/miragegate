// Package store implements the two-tier state layer for MirageGate:
//
//   - HOT tier:  an in-memory TTL sliding-window cache for correlation state
//     (per-actor IP maps used by proxy-hopping velocity detection).
//   - COLD tier: forensic persistence of actors, events, evidence bundles
//     and settings (SQLite in WAL mode by default, Redis when configured).
//
// Implementations must be safe for concurrent use.
package store

import (
	"sort"
	"sync"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// StateStore is the contract every storage backend fulfils.
type StateStore interface {
	// ── cold tier ──────────────────────────────────────────────────────
	UpsertActor(a *model.Actor) error
	GetActor(key string) (*model.Actor, bool)
	ListActors() ([]model.Actor, error)
	AddEvent(actorKey string, e model.RequestEvent) error
	RecentEvents(actorKey string, limit int) ([]model.RequestEvent, error)
	// PruneEventsBefore deletes stored events older than cutoff (event
	// retention). Evidence bundles are NEVER pruned — they are append-only
	// forensic artifacts (AGENTS.md §3). Returns the number of events deleted.
	PruneEventsBefore(cutoff time.Time) (int64, error)
	SaveBundle(b *model.EvidenceBundle) error
	GetBundle(id string) (*model.EvidenceBundle, bool)
	ListBundles() ([]model.EvidenceBundle, error)
	GetSetting(key string) (string, bool)
	SetSetting(key, value string) error

	// ── auth (built-in users + programmatic API keys) ──────────────────
	CreateUser(username, passwordHash string) error
	GetUser(username string) (*model.UserRecord, bool)
	CountUsers() (int, error)
	UpdateUserPassword(username, passwordHash string) error
	CreateAPIKey(rec *model.APIKeyRecord) error
	GetAPIKeyByHash(keyHash string) (*model.APIKeyRecord, bool)
	ListAPIKeys() ([]model.APIKeyRecord, error)
	SetAPIKeyLastUsed(id string, at time.Time) error
	RevokeAPIKey(id string) error

	// ── red-team suppression rules (v1.3.0) ────────────────────────────
	CreateSuppressionRule(rec *model.SuppressionRule) error
	ListSuppressionRules() ([]model.SuppressionRule, error)
	UpdateSuppressionRule(rec *model.SuppressionRule) error
	DeleteSuppressionRule(id string) error

	// ── hot tier (sliding-window correlation state) ────────────────────
	RecordIP(actorKey, ip string, at time.Time)
	RecentIPs(actorKey string, window time.Duration, now time.Time) []string

	Close() error
}

// HotCache is the in-memory TTL sliding-window tier shared by the store
// implementations. It tracks, per actor, the (ip, last-seen) pairs that fall
// inside the correlation window and prunes entries lazily.
type HotCache struct {
	mu  sync.Mutex
	ttl time.Duration
	ips map[string]map[string]time.Time // actorKey -> ip -> last seen
	seq map[string][]string             // actorKey -> insertion order (pruning hint)
}

// NewHotCache returns a cache whose entries expire after ttl of inactivity.
func NewHotCache(ttl time.Duration) *HotCache {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &HotCache{
		ttl: ttl,
		ips: make(map[string]map[string]time.Time),
		seq: make(map[string][]string),
	}
}

// Record stamps ip as seen for actorKey at time at, pruning expired entries.
func (c *HotCache) Record(actorKey, ip string, at time.Time) {
	if actorKey == "" || ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ips[actorKey] == nil {
		c.ips[actorKey] = make(map[string]time.Time)
	}
	if _, existed := c.ips[actorKey][ip]; !existed {
		c.seq[actorKey] = append(c.seq[actorKey], ip)
	}
	c.ips[actorKey][ip] = at
	c.pruneLocked(at)
}

// RecentIPs returns the distinct IPs seen for actorKey within window before
// now, ordered by last-seen (most recent first).
func (c *HotCache) RecentIPs(actorKey string, window time.Duration, now time.Time) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.ips[actorKey]
	if len(m) == 0 {
		return nil
	}
	type pair struct {
		ip string
		at time.Time
	}
	pairs := make([]pair, 0, len(m))
	for ip, at := range m {
		if now.Sub(at) <= window {
			pairs = append(pairs, pair{ip, at})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].at.After(pairs[j].at) })
	out := make([]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, p.ip)
	}
	return out
}

// Len returns the number of live (actor, ip) entries; used by tests.
func (c *HotCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, m := range c.ips {
		n += len(m)
	}
	return n
}

// pruneLocked drops entries older than the cache TTL. Caller holds mu.
func (c *HotCache) pruneLocked(now time.Time) {
	for key, m := range c.ips {
		for ip, at := range m {
			if now.Sub(at) > c.ttl {
				delete(m, ip)
			}
		}
		if len(m) == 0 {
			delete(c.ips, key)
			delete(c.seq, key)
		}
	}
}
