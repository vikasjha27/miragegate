// v1_feed_stix.go implements the v1.4.0 live STIX 2.1 threat-intelligence
// feed: GET /api/v1/feeds/stix (Bearer API key authenticated) returns one
// aggregated STIX 2.1 bundle covering every confirmed autonomous-AI actor
// observed in the last 24 hours — their rotating-proxy IPs, user agents and
// canary-triggered indicators — so external SIEMs/TIPs (MISP, OpenCTI,
// Microsoft Sentinel) can poll MirageGate continuously.
package api

import (
	"net/http"
	"sort"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/stix"
)

// feedWindow is the lookback of the live feed: confirmed actors last seen
// within this window are included.
const feedWindow = 24 * time.Hour

func (s *Server) v1FeedSTIX(w http.ResponseWriter, _ *http.Request) {
	if s.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "store unavailable"})
		return
	}

	actors, err := s.Store.ListActors()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "list actors: " + err.Error()})
		return
	}

	cutoff := time.Now().UTC().Add(-feedWindow)
	docs := make([]stix.ActorData, 0, len(actors))
	for _, a := range actors {
		// Feed scope: canary-confirmed actors active in the last 24h.
		// (Suppressed drill actors are included on purpose — the feed
		// describes observed attacker behaviour, not alert routing.)
		if !a.Confirmed || a.LastSeen.Before(cutoff) {
			continue
		}
		doc := stix.ActorData{
			ActorKey:      a.Key,
			IPs:           a.IPs,
			FirstSeen:     a.FirstSeen,
			LastSeen:      a.LastSeen,
			ObservedCount: a.EventCount,
			Score:         a.Score,
			Status:        a.Status,
			Confirmed:     a.Confirmed,
		}
		// User agents + top target come from the live session timeline when
		// the actor is still hot; cold actors ship without them (the IOCs
		// that matter — IPs and the indicator pattern — are always present).
		if detail, ok := s.Corr.SessionDetail(a.Key); ok {
			seen := map[string]bool{}
			for _, t := range detail.Timeline {
				if t.UserAgent != "" && !seen[t.UserAgent] {
					seen[t.UserAgent] = true
					doc.UserAgents = append(doc.UserAgents, t.UserAgent)
				}
			}
			sort.Strings(doc.UserAgents)
			doc.TopPath = detail.TopPath
		}
		docs = append(docs, doc)
	}

	bundle := stix.BuildFeed(docs, time.Now().UTC())
	// TIP pollers must not cache stale IOCs.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, bundle)
}
