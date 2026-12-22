// v1_forwardauth.go implements the v1.4.0 sub-millisecond reverse-proxy
// ForwardAuth endpoint consumed by Traefik ForwardAuth middlewares, Nginx
// auth_request subrequests and Envoy ext_authz check servers.
//
// Contract (identical across all three integrations):
//
//	HTTP 200            → allow   (X-MirageGate-Action: allow)
//	HTTP 403            → block   (X-MirageGate-Action: block)
//	HTTP 200|418*       → honeypot (X-MirageGate-Action: honeypot,
//	                        X-MirageGate-Actor: <actor_id> — proxies route
//	                        the request straight at miragegate-honeypot)
//
// *418 "I'm a teapot" is configurable (FORWARD_AUTH_HONEYPOT_STATUS) for
// operators who prefer a status code no upstream cache/proxy interprets.
//
// The hot path is pure in-memory: the reactor's enforcement snapshot (IP-
// keyed + ActorKey-keyed, rebuilt on every map regeneration) — zero SQLite
// locks, no allocations beyond the response headers.
package api

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"github.com/miragegate/miragegate/core-engine/internal/reactor"
)

// v1ForwardAuth authenticates one reverse-proxy subrequest. Authentication
// is the shared X-Mirage-Secret (same token as the honeypot callback), so
// proxies only ever need one secret configured.
func (s *Server) v1ForwardAuth(w http.ResponseWriter, r *http.Request) {
	got := r.Header.Get("X-Mirage-Secret")
	if s.CanaryToken == "" ||
		subtle.ConstantTimeCompare([]byte(got), []byte(s.CanaryToken)) != 1 {
		http.Error(w, "invalid X-Mirage-Secret", http.StatusUnauthorized)
		return
	}

	ip := forwardAuthIP(r)
	actorKey := r.Header.Get("X-MirageGate-Actor")

	action, matched := reactor.ActionAllow, ""
	if s.Engine != nil {
		action, matched = s.Engine.ForwardAuthAction(ip, actorKey)
	}

	w.Header().Set("X-MirageGate-Action", action)
	if matched != "" {
		// Mesh/proxy propagation: upstreams can pin subsequent requests to
		// the same actor (and route honeypot verdicts at the decoy surface).
		w.Header().Set("X-MirageGate-Actor", matched)
	}

	switch action {
	case reactor.ActionBlock:
		writeJSON(w, http.StatusForbidden, map[string]any{"action": action})
	case reactor.ActionHoneypot:
		// Configurable divert status: 200 (default) or 418. Anything else
		// falls back to 200 — every 2xx means "allow" to ForwardAuth
		// consumers, and the X-MirageGate-Action header carries the truth.
		status := s.HoneypotAuthStatus
		if status != 418 {
			status = http.StatusOK
		}
		writeJSON(w, status, map[string]any{"action": action})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"action": action})
	}
}

// forwardAuthIP extracts the originating client IP: X-Forwarded-For (first
// token — the client, per RFC 7239 convention), then X-Real-IP, then the
// connection remote address.
func forwardAuthIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
	}
	if real := strings.TrimSpace(r.Header.Get("X-Real-IP")); real != "" {
		if ip := net.ParseIP(real); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}
