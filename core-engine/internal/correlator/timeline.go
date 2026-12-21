package correlator

import (
	"sort"
	"strings"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// Forensic timeline phase labels (Probe → Pause → Pivot).
const (
	PhaseProbe  = "probe"  // first request on a route
	PhaseRecon  = "recon"  // schema-harvesting probe
	PhasePivot  = "pivot"  // payload mutated on a previously-seen route
	PhaseRepeat = "repeat" // identical payload re-sent
	PhaseTrap   = "trap"   // observation from the honeypot
)

// TimelineEntry is one row of the chronological Probe → Pause → Pivot
// forensic timeline. DeltaMS is the inter-arrival latency since the previous
// event (the "pause" measurement); gaps inside the 2s–15s cadence band are
// rendered as annotated pauses by the UI.
type TimelineEntry struct {
	Seq        int       `json:"seq"`
	At         time.Time `json:"at"`
	DeltaMS    int64     `json:"delta_ms"`
	SourceIP   string    `json:"source_ip"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Query      string    `json:"query,omitempty"`
	StatusCode int       `json:"status_code,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	Phase      string    `json:"phase"`
	Classes    []string  `json:"classes,omitempty"`
	Payload    string    `json:"payload,omitempty"`
	// Suppressed marks red-team drill traffic on the forensic timeline.
	Suppressed       bool   `json:"suppressed,omitempty"`
	SuppressionLabel string `json:"suppression_label,omitempty"`
}

// MutationSample is one captured payload mutation on a route, in
// chronological order — the UI renders consecutive samples as diffs.
type MutationSample struct {
	Route   string    `json:"route"`
	At      time.Time `json:"at"`
	Payload string    `json:"payload"`
	Classes []string  `json:"classes"`
}

// SessionDetail is everything the actor detail view needs: the actor
// snapshot, its top target path, the forensic timeline, and the captured
// payload mutations.
type SessionDetail struct {
	Actor     model.Actor      `json:"actor"`
	TopPath   string           `json:"top_path"`
	Timeline  []TimelineEntry  `json:"timeline"`
	Mutations []MutationSample `json:"mutations"`
}

// ActorRow is a radar-table row: the actor snapshot plus its top target path.
type ActorRow struct {
	model.Actor
	TopPath string `json:"top_path"`
}

// SessionDetail returns the forensic detail for one actor. Live sessions are
// used when present; otherwise the detail is reconstructed from the cold
// store (so actors survive process restarts).
func (c *Correlator) SessionDetail(key string) (SessionDetail, bool) {
	c.mu.Lock()
	if sess, ok := c.sessions[key]; ok {
		detail := buildDetail(sess.snapshot(), sess.Events)
		c.mu.Unlock()
		return detail, true
	}
	c.mu.Unlock()

	if c.store == nil {
		return SessionDetail{}, false
	}
	a, ok := c.store.GetActor(key)
	if !ok {
		return SessionDetail{}, false
	}
	stored, err := c.store.RecentEvents(key, maxSessionEvents)
	if err != nil {
		return SessionDetail{}, false
	}
	// RecentEvents is newest-first; the timeline must be chronological.
	events := make([]model.RequestEvent, 0, len(stored))
	for i := len(stored) - 1; i >= 0; i-- {
		events = append(events, stored[i])
	}
	return buildDetail(*a, events), true
}

// ActorRows returns every live session as a radar row (highest score first).
func (c *Correlator) ActorRows() []ActorRow {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ActorRow, 0, len(c.sessions))
	for _, s := range c.sessions {
		out = append(out, ActorRow{Actor: s.snapshot(), TopPath: topPathOf(s.Events)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

// buildDetail assembles the forensic timeline from a chronologically sorted
// (or sort-stable) event list. Phases are derived per route:
//
//	first request on route        → probe
//	same route, new payload       → pivot
//	same route, identical payload → repeat
//	recon target                  → recon
//	honeypot-sourced              → trap
func buildDetail(a model.Actor, events []model.RequestEvent) SessionDetail {
	sorted := make([]model.RequestEvent, len(events))
	copy(sorted, events)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})

	detail := SessionDetail{
		Actor:     a,
		TopPath:   topPathOf(sorted),
		Timeline:  make([]TimelineEntry, 0, len(sorted)),
		Mutations: []MutationSample{},
	}

	routeSeen := map[string]bool{}
	routeLastFP := map[string]string{}
	var prev time.Time

	for i, e := range sorted {
		route := RoutePattern(e.Path)
		entry := TimelineEntry{
			Seq:              i + 1,
			At:               e.Timestamp,
			SourceIP:         e.SourceIP,
			Method:           e.Method,
			Path:             e.Path,
			Query:            e.Query,
			StatusCode:       e.StatusCode,
			UserAgent:        e.UserAgent,
			Suppressed:       e.Suppressed,
			SuppressionLabel: e.SuppressionLabel,
		}
		if i > 0 && !prev.IsZero() && !e.Timestamp.Before(prev) {
			entry.DeltaMS = e.Timestamp.Sub(prev).Milliseconds()
		}
		prev = e.Timestamp

		payload := strings.TrimSpace(e.Query)
		if payload == "" {
			payload = strings.TrimSpace(e.Body)
		}
		if len(payload) > 160 {
			payload = payload[:160] + "…"
		}
		entry.Payload = payload

		classes := ClassifyPayloads(e.Query + " " + e.Path + " " + e.Body)
		for _, cl := range classes {
			entry.Classes = append(entry.Classes, string(cl))
		}

		switch {
		case e.Source == model.SourceHoneypot:
			entry.Phase = PhaseTrap
		case isReconPath(e.Path):
			entry.Phase = PhaseRecon
		default:
			fp := payloadFingerprint(e)
			switch {
			case !routeSeen[route]:
				entry.Phase = PhaseProbe
				routeSeen[route] = true
			case routeLastFP[route] != fp:
				entry.Phase = PhasePivot
			default:
				entry.Phase = PhaseRepeat
			}
			routeLastFP[route] = fp
		}

		detail.Timeline = append(detail.Timeline, entry)

		if len(classes) > 0 {
			detail.Mutations = append(detail.Mutations, MutationSample{
				Route:   route,
				At:      e.Timestamp,
				Payload: payload,
				Classes: entry.Classes,
			})
		}
	}

	if len(detail.Mutations) > 50 {
		detail.Mutations = detail.Mutations[len(detail.Mutations)-50:]
	}
	return detail
}

// topPathOf returns the most-hit route pattern among events (lexicographic
// tie-break for determinism).
func topPathOf(events []model.RequestEvent) string {
	counts := make(map[string]int, len(events))
	for _, e := range events {
		counts[RoutePattern(e.Path)]++
	}
	best, bestN := "", 0
	for p, n := range counts {
		if n > bestN || (n == bestN && (best == "" || p < best)) {
			best, bestN = p, n
		}
	}
	return best
}
