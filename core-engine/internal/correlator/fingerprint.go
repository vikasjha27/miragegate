// Package correlator links events from rotating proxy IPs into unified
// ActorSessions, scores them with the autonomous AI behavioral scorer, and
// exports SHA-256 hashed forensic evidence bundles on threshold crossing.
package correlator

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ActorKey computes the cross-IP composite fingerprint:
//
//	SHA256(TLS_Hint + Normalized_Header_Order + UserAgent_Family + Endpoint_Cluster)
//
// It is stable across IP rotation (IPs never enter the hash) and sensitive to
// client-stack changes (header order, UA family, endpoint cluster).
func ActorKey(e model.RequestEvent) string {
	tlsHint := e.TLSHint
	if tlsHint == "" {
		tlsHint = "plain"
	}
	material := strings.Join([]string{
		tlsHint,
		NormalizedHeaderOrder(e),
		UserAgentFamily(e.UserAgent),
		EndpointCluster(e.Path),
	}, "|")
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

// NormalizedHeaderOrder renders the header fingerprint: lowercased header
// names in wire-appearance order. When the source could not preserve order
// (HeaderOrder empty), it falls back to sorted names so the fingerprint stays
// deterministic for the same header set.
func NormalizedHeaderOrder(e model.RequestEvent) string {
	if len(e.HeaderOrder) > 0 {
		seen := make(map[string]bool, len(e.HeaderOrder))
		parts := make([]string, 0, len(e.HeaderOrder))
		for _, h := range e.HeaderOrder {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			parts = append(parts, h)
		}
		if len(parts) > 0 {
			return strings.Join(parts, ",")
		}
	}
	names := make([]string, 0, len(e.Headers))
	for k := range e.Headers {
		names = append(names, strings.ToLower(strings.TrimSpace(k)))
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// UserAgentFamily maps a full User-Agent string to a coarse family token. The
// family is deliberately coarse so that version bumps (curl/8.3 -> curl/8.4)
// do not split an actor, while genuinely different tooling does.
func UserAgentFamily(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "":
		return "empty"
	case strings.Contains(l, "curl"):
		return "curl"
	case strings.Contains(l, "wget"):
		return "wget"
	case strings.Contains(l, "go-http-client"):
		return "go-http-client"
	case strings.Contains(l, "python-requests"):
		return "python-requests"
	case strings.Contains(l, "python-urllib"), strings.Contains(l, "python/"):
		return "python"
	case strings.Contains(l, "node-fetch"), strings.Contains(l, "axios"), strings.HasPrefix(l, "node"):
		return "node"
	case strings.Contains(l, "okhttp"):
		return "okhttp"
	case strings.Contains(l, "java/"), strings.Contains(l, "apache-httpclient"):
		return "java"
	case strings.Contains(l, "bot"), strings.Contains(l, "crawl"),
		strings.Contains(l, "spider"), strings.Contains(l, "scan"),
		strings.Contains(l, "nikto"), strings.Contains(l, "nmap"),
		strings.Contains(l, "sqlmap"), strings.Contains(l, "ffuf"), strings.Contains(l, "gobuster"):
		return "scanner"
	case strings.Contains(l, "edg"):
		return "edge"
	case strings.Contains(l, "opr") || strings.Contains(l, "opera"):
		return "opera"
	case strings.Contains(l, "chrome"), strings.Contains(l, "crios"):
		return "chrome"
	case strings.Contains(l, "firefox"), strings.Contains(l, "fxios"):
		return "firefox"
	case strings.Contains(l, "safari"):
		return "safari"
	default:
		return "other"
	}
}

// idSegment matches path segments that are almost certainly identifiers
// (numbers, UUIDs, long hex/base64ish blobs) and are therefore normalized to
// ":id" so that /v1/users/42 and /v1/users/77 cluster together.
var idSegment = regexp.MustCompile(
	`^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}` +
		`|[0-9]+` +
		`|[0-9a-fA-F]{12,}` +
		`|[A-Za-z0-9_-]{22,})$`)

// RoutePattern normalizes a request path into an ID-normalized route pattern.
// It is the granularity used for adaptive-payload-mutation grouping ("same
// route/parameter"):
//
//	/v1/users/42/profile  ->  /v1/users/:id/profile
//	/v1/users/77          ->  /v1/users/:id
//	/v1/chat/completions  ->  /v1/chat/completions
func RoutePattern(path string) string {
	path = stripQueryFragment(path)
	path = strings.Trim(path, "/")
	if path == "" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if idSegment.MatchString(s) {
			segs[i] = ":id"
		}
	}
	return "/" + strings.Join(segs, "/")
}

// Static surfaces get their own fingerprint cluster so CDN/asset noise never
// merges with dynamic-surface actors. Everything else collapses into the
// "dynamic" campaign cluster: an attacker's recon probes, schema harvesting
// and inference attacks then unify into ONE ActorSession when the client
// stack (TLS hint + header order + UA family) matches.
var staticPrefixes = []string{
	"/static/", "/assets/", "/public/", "/media/", "/img/", "/images/",
	"/css/", "/js/", "/fonts/", "/bundles/",
}

var staticExact = map[string]bool{
	"/favicon.ico":          true,
	"/robots.txt":           true,
	"/sitemap.xml":          true,
	"/manifest.json":        true,
	"/apple-touch-icon.png": true,
	"/browserconfig.xml":    true,
}

// EndpointCluster returns the coarse target-surface cluster used in the
// ActorKey fingerprint (campaign-level linking, see docs/ARCHITECTURE.md §2).
func EndpointCluster(path string) string {
	p := stripQueryFragment(path)
	if isStaticPath(p) {
		return RoutePattern(p)
	}
	return "dynamic"
}

func isStaticPath(p string) bool {
	l := strings.ToLower(p)
	if staticExact[l] {
		return true
	}
	for _, pre := range staticPrefixes {
		if strings.HasPrefix(l, pre) {
			return true
		}
	}
	return false
}

func stripQueryFragment(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		return path[:i]
	}
	return path
}
