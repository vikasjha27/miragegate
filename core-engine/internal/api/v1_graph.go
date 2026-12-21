// v1_graph.go implements the Enterprise SOC data endpoints (v1.2.0):
//
//   - GET /api/v1/graph    — nodes/edges JSON for the interactive Cross-IP
//     Correlation Graph (actor, proxy IP, target route and honeypot nodes).
//   - GET /api/v1/factors  — telemetry summary: how many live actors carry
//     each detection factor (Cadence / Mutation / Proxy Hopping / Recon /
//     Canary), rendered as chips for the dashboard bar or JSON.
package api

import (
	"net/http"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── correlation graph ────────────────────────────────────────────────────

// graphNode is one vertex of the correlation graph.
type graphNode struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // actor | ip | target | honeypot
	Label     string `json:"label"`
	Score     int    `json:"score,omitempty"`     // actor
	Status    string `json:"status,omitempty"`    // actor action badge
	Confirmed bool   `json:"confirmed,omitempty"` // actor canary-confirmed
	Hits      int    `json:"hits,omitempty"`      // ip: requests, target: probes
	IP        string `json:"ip,omitempty"`        // ip node
	Target    string `json:"target,omitempty"`    // target node (route pattern)
}

// graphEdge connects two nodes (uses_ip | probed | trapped | canary).
type graphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Weight int    `json:"weight,omitempty"`
}

// graphResponse is the full graph payload.
type graphResponse struct {
	GeneratedAt   time.Time   `json:"generated_at"`
	WindowMinutes int         `json:"window_minutes"`
	Actors        int         `json:"actors"`
	Nodes         []graphNode `json:"nodes"`
	Edges         []graphEdge `json:"edges"`
}

const honeypotNodeID = "honeypot"

// v1Graph builds the Cross-IP Correlation Graph for all active/recent
// correlated clusters. Always JSON — it is a data endpoint consumed by the
// dashboard's vanilla-JS SVG renderer.
func (s *Server) v1Graph(w http.ResponseWriter, _ *http.Request) {
	window := s.Corr.Window()
	sessions := s.Corr.CorrelationGraph(window)

	nodes := make([]graphNode, 0, len(sessions)*4)
	edges := make([]graphEdge, 0, len(sessions)*6)
	nodeIndex := make(map[string]int, len(nodes))
	edgeIndex := make(map[string]int, len(edges))

	nodeAt := func(n graphNode) int {
		if idx, ok := nodeIndex[n.ID]; ok {
			// Accumulate hits on shared nodes (targets, honeypot).
			nodes[idx].Hits += n.Hits
			return idx
		}
		nodeIndex[n.ID] = len(nodes)
		nodes = append(nodes, n)
		return len(nodes) - 1
	}
	edgeAt := func(e graphEdge) int {
		key := e.Source + ">" + e.Target + ">" + e.Kind
		if idx, ok := edgeIndex[key]; ok {
			edges[idx].Weight += e.Weight
			return idx
		}
		edgeIndex[key] = len(edges)
		edges = append(edges, e)
		return len(edges) - 1
	}

	for _, gs := range sessions {
		short := gs.Actor.Key
		if len(short) > 12 {
			short = short[:12]
		}
		actorID := "actor:" + gs.Actor.Key
		nodeAt(graphNode{
			ID: actorID, Kind: "actor", Label: short + "…",
			Score: gs.Actor.Score, Status: gs.Actor.Status, Confirmed: gs.Actor.Confirmed,
		})

		// Rotating proxy source IPs.
		for ip, hits := range gs.IPHits {
			ipIdx := nodeAt(graphNode{ID: "ip:" + ip, Kind: "ip", Label: ip, IP: ip, Hits: hits})
			edgeAt(graphEdge{Source: actorID, Target: nodes[ipIdx].ID, Kind: "uses_ip", Weight: hits})
		}

		// Top probed target routes (shared across actors by pattern).
		for route, hits := range gs.Targets {
			tgtIdx := nodeAt(graphNode{ID: "target:" + route, Kind: "target", Label: route, Target: route, Hits: hits})
			edgeAt(graphEdge{Source: actorID, Target: nodes[tgtIdx].ID, Kind: "probed", Weight: hits})
		}

		// Honeypot node when trapped or canary-triggered.
		if gs.Traps > 0 || gs.Canary || gs.Actor.Status == model.StatusHoneypot {
			kind := "trapped"
			if gs.Canary {
				kind = "canary"
			}
			weight := gs.Traps
			if weight < 1 {
				weight = 1
			}
			nodeAt(graphNode{ID: honeypotNodeID, Kind: "honeypot", Label: "miragegate-honeypot", Hits: gs.Traps})
			edgeAt(graphEdge{Source: actorID, Target: honeypotNodeID, Kind: kind, Weight: weight})
		}
	}

	writeJSON(w, http.StatusOK, graphResponse{
		GeneratedAt:   time.Now().UTC(),
		WindowMinutes: int(window.Minutes()),
		Actors:        len(sessions),
		Nodes:         nodes,
		Edges:         edges,
	})
}

// ── telemetry summary (factor hits) ──────────────────────────────────────

type factorChip struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Color string `json:"-"`
}

// v1Factors reports how many live actors carry each detection factor.
func (s *Server) v1Factors(w http.ResponseWriter, r *http.Request) {
	rows := s.Corr.ActorRows()
	counts := map[string]int{
		correlator.FactorCadence:  0,
		correlator.FactorMutation: 0,
		correlator.FactorVelocity: 0,
		correlator.FactorRecon:    0,
		correlator.FactorCanary:   0,
	}
	for _, row := range rows {
		for _, f := range row.Factors {
			if _, ok := counts[f.ID]; ok {
				counts[f.ID]++
			}
		}
	}

	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{
			"total_actors": len(rows),
			"cadence":      counts[correlator.FactorCadence],
			"mutation":     counts[correlator.FactorMutation],
			"velocity":     counts[correlator.FactorVelocity],
			"recon":        counts[correlator.FactorRecon],
			"canary":       counts[correlator.FactorCanary],
		})
		return
	}

	chips := []factorChip{
		{Name: "Cadence", Count: counts[correlator.FactorCadence], Color: "bg-cyan-400"},
		{Name: "Mutation", Count: counts[correlator.FactorMutation], Color: "bg-rose-400"},
		{Name: "Proxy Hopping", Count: counts[correlator.FactorVelocity], Color: "bg-amber-400"},
		{Name: "Recon", Count: counts[correlator.FactorRecon], Color: "bg-violet-400"},
		{Name: "Canary", Count: counts[correlator.FactorCanary], Color: "bg-fuchsia-400"},
	}
	writePartial(w, factorsTmpl, map[string]any{
		"total": len(rows),
		"chips": chips,
	})
}
