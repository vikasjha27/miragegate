// Package ingestor passively tails reverse-proxy access logs and normalizes
// them into model.RequestEvent structs. It supports Nginx, Caddy, Envoy and
// Traefik JSON access logs with automatic shape detection.
package ingestor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// Recognized log formats.
const (
	FormatAuto    = "auto"
	FormatNginx   = "nginx"
	FormatCaddy   = "caddy"
	FormatEnvoy   = "envoy"
	FormatTraefik = "traefik"
)

// ParseLine normalizes one access-log line. format may be FormatAuto to sniff
// the emitter from the JSON shape. The second return value reports whether the
// line was recognized (unparseable lines are dropped silently by the tailer).
func ParseLine(line []byte, format string) (*model.RequestEvent, bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil, false
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, false
	}
	lc := lowerMap(doc)

	switch strings.ToLower(format) {
	case FormatNginx:
		return parseNginx(line, doc, lc), true
	case FormatCaddy:
		return parseCaddy(line, doc, lc), true
	case FormatEnvoy:
		return parseEnvoy(line, doc, lc), true
	case FormatTraefik:
		return parseTraefik(line, doc, lc), true
	case FormatAuto, "":
		// fall through to detection
	default:
		return nil, false
	}

	// ── auto-detect by JSON shape ──────────────────────────────────────
	switch {
	case hasAny(lc, "remote_addr", "request_uri", "http_user_agent", "time_local"):
		return parseNginx(line, doc, lc), true
	case hasAny(lc, "clienthost", "requestpath", "startutc", "downstreamstatus"):
		return parseTraefik(line, doc, lc), true
	case hasAny(lc, "logger") && hasNested(lc, "request", "remote_ip"):
		return parseCaddy(line, doc, lc), true
	case hasAny(lc, "authority") && hasAny(lc, "path", "response_code", "response_flags"):
		return parseEnvoy(line, doc, lc), true
	case hasNested(lc, "request", "remote_ip"):
		return parseCaddy(line, doc, lc), true
	default:
		return parseGeneric(line, doc, lc)
	}
}

// ── shape helpers ────────────────────────────────────────────────────────

func lowerMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[strings.ToLower(k)] = v
	}
	return out
}

func hasAny(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func hasNested(m map[string]any, parent string, child string) bool {
	p, ok := m[parent].(map[string]any)
	if !ok {
		return false
	}
	_, ok = p[child]
	return ok
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch tv := v.(type) {
		case string:
			if tv != "" {
				return tv
			}
		case json.Number:
			return tv.String()
		case float64:
			return strconv.FormatFloat(tv, 'f', -1, 64)
		}
	}
	return ""
}

func integer(m map[string]any, keys ...string) int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch tv := v.(type) {
		case json.Number:
			if n, err := tv.Int64(); err == nil {
				return int(n)
			}
		case float64:
			return int(tv)
		case string:
			if n, err := strconv.Atoi(tv); err == nil {
				return n
			}
		}
	}
	return 0
}

// objectKeys returns the top-level keys of a JSON object in wire-appearance
// order plus the raw value of each key. It is used to reconstruct
// Normalized_Header_Order from emitters that log headers as objects.
func objectKeys(raw []byte) ([]string, map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil, false
	}
	var keys []string
	raws := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return keys, raws, true
		}
		name, ok := tok.(string)
		if !ok {
			var skip json.RawMessage
			_ = dec.Decode(&skip)
			continue
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return keys, raws, true
		}
		keys = append(keys, name)
		raws[name] = val
	}
	return keys, raws, true
}

// headerOrderFromRaw extracts header names (with the given prefix stripped)
// from the top-level keys of a JSON object, preserving appearance order.
func headerOrderFromRaw(raw []byte, prefix string) []string {
	keys, _, ok := objectKeys(raw)
	if !ok {
		return nil
	}
	var out []string
	for _, k := range keys {
		low := strings.ToLower(k)
		if prefix != "" {
			if !strings.HasPrefix(low, prefix) {
				continue
			}
			low = strings.TrimPrefix(low, prefix)
		}
		low = strings.ReplaceAll(low, "_", "-")
		out = append(out, low)
	}
	return out
}

// ── per-format parsers ───────────────────────────────────────────────────

// parseNginx handles `log_format json` access logs. Nginx logs request headers
// as http_* keys; their appearance order feeds Normalized_Header_Order.
func parseNginx(raw []byte, doc, lc map[string]any) *model.RequestEvent {
	ev := &model.RequestEvent{
		Source:    model.SourceNginx,
		Raw:       string(raw),
		SourceIP:  str(lc, "remote_addr", "realip_remote_addr"),
		Method:    str(lc, "request_method"),
		UserAgent: str(lc, "http_user_agent"),
		TLSHint:   str(lc, "tls_hint", "ssl_protocol"),
	}
	uri := str(lc, "request_uri", "uri")
	if uri == "" {
		if req := str(lc, "request"); req != "" {
			if parts := strings.Fields(req); len(parts) >= 2 {
				if ev.Method == "" {
					ev.Method = parts[0]
				}
				uri = parts[1]
			}
		}
	}
	ev.Path, ev.Query = splitURI(uri)
	ev.StatusCode = integer(lc, "status")
	ev.Timestamp = parseTimeAny(lc, "time_iso8601", "@timestamp", "time_local")

	ev.Headers = make(map[string]string)
	for k, v := range doc {
		low := strings.ToLower(k)
		if !strings.HasPrefix(low, "http_") {
			continue
		}
		if s, ok := v.(string); ok {
			ev.Headers[strings.ReplaceAll(strings.TrimPrefix(low, "http_"), "_", "-")] = s
		}
	}
	if order := headerOrderFromRaw(raw, "http_"); len(order) > 0 {
		ev.HeaderOrder = order
	}
	return ev
}

// parseCaddy handles Caddy's JSON access log (logger=http.log.access), where
// headers arrive as an object of string arrays under request.headers. Header
// ORDER is recovered by walking the original raw bytes (a map round-trip
// would destroy it), feeding Normalized_Header_Order.
func parseCaddy(raw []byte, doc, lc map[string]any) *model.RequestEvent {
	ev := &model.RequestEvent{
		Source:     model.SourceCaddy,
		Raw:        string(raw),
		SourceIP:   str(lc, "remote_ip"),
		TLSHint:    str(lc, "tls_hint"),
		StatusCode: integer(lc, "status"),
	}
	if ts := timeFromNumber(lc["ts"]); !ts.IsZero() {
		ev.Timestamp = ts
	}
	// Walk raw bytes so nested key order survives.
	if _, raws, ok := objectKeys(raw); ok {
		if reqRaw, exists := raws["request"]; exists {
			_, reqRaws, ok := objectKeys(reqRaw)
			if ok {
				reqLC := lowerMapFromRaw(reqRaw)
				ev.SourceIP = pickNonEmpty(ev.SourceIP, str(reqLC, "remote_ip"))
				ev.Method = str(reqLC, "method")
				ev.Path, ev.Query = splitURI(str(reqLC, "uri"))
				if hdrRaw, exists := reqRaws["headers"]; exists {
					hdrKeys, hdrRaws, ok := objectKeys(hdrRaw)
					if ok {
						ev.Headers = make(map[string]string, len(hdrKeys))
						ev.HeaderOrder = make([]string, 0, len(hdrKeys))
						for _, hk := range hdrKeys {
							var vals []string
							if err := json.Unmarshal(hdrRaws[hk], &vals); err == nil && len(vals) > 0 {
								ev.Headers[strings.ToLower(hk)] = vals[0]
							}
							ev.HeaderOrder = append(ev.HeaderOrder, strings.ToLower(hk))
						}
					}
				}
			}
		}
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = parseTimeAny(lc, "ts", "@timestamp")
	}
	return ev
}

func lowerMapFromRaw(raw []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return map[string]any{}
	}
	return lowerMap(m)
}

// parseTraefik handles Traefik v2/v3 JSON access logs (PascalCase keys such as
// ClientHost, RequestPath, DownstreamStatus, StartUTC).
func parseTraefik(raw []byte, doc, lc map[string]any) *model.RequestEvent {
	ev := &model.RequestEvent{
		Source:     model.SourceTraefik,
		Raw:        string(raw),
		SourceIP:   str(lc, "clienthost", "client_addr"),
		Method:     str(lc, "requestmethod", "request_method"),
		StatusCode: integer(lc, "downstreamstatus", "status"),
		TLSHint:    str(lc, "tls_hint"),
	}
	ev.Path, ev.Query = splitURI(str(lc, "requestpath", "request_path"))
	ev.Timestamp = parseTimeAny(lc, "startutc", "start_utc", "@timestamp")
	if headers := lc["requestheaders"]; headers != nil {
		ev.Headers = stringMap(headers)
	}
	return ev
}

// parseEnvoy handles Envoy JSON access logs (authority/path/method/
// response_code/...). User agent and forwarded-for keys vary by formatter
// config, so both underscore and dash variants are probed.
func parseEnvoy(raw []byte, doc, lc map[string]any) *model.RequestEvent {
	ev := &model.RequestEvent{
		Source:     model.SourceEnvoy,
		Raw:        string(raw),
		Method:     str(lc, "method"),
		StatusCode: integer(lc, "response_code", "status"),
		TLSHint:    str(lc, "tls_hint", "tls_version"),
	}
	ev.SourceIP = str(lc, "x_forwarded_for", "x-forwarded-for", "downstream_remote_address")
	if ev.SourceIP != "" {
		// x-forwarded-for may carry a chain; the actor's edge IP is the first.
		ev.SourceIP = strings.TrimSpace(strings.Split(ev.SourceIP, ",")[0])
	}
	ev.Path, ev.Query = splitURI(str(lc, "path", "url"))
	ev.UserAgent = str(lc, "user_agent", "user-agent")
	ev.Timestamp = parseTimeAny(lc, "start_time", "@timestamp")
	if headers := lc["request_headers_object"]; headers != nil {
		ev.Headers = stringMap(headers)
	}
	return ev
}

// parseGeneric is the last-resort normalizer for any other JSON access log:
// it probes a broad set of common field names.
func parseGeneric(raw []byte, doc, lc map[string]any) (*model.RequestEvent, bool) {
	ev := &model.RequestEvent{
		Source:     "generic",
		Raw:        string(raw),
		Method:     str(lc, "method", "request_method"),
		StatusCode: integer(lc, "status", "status_code", "response_code", "downstreamstatus"),
		UserAgent:  str(lc, "user_agent", "useragent", "http_user_agent"),
		SourceIP:   str(lc, "remote_addr", "remote_ip", "client_ip", "clientip", "source_ip", "ip", "clienthost", "x_forwarded_for"),
	}
	uri := str(lc, "path", "uri", "request_uri", "requestpath", "request_path", "url", "clientrequesturi", "requestprotoversion")
	ev.Path, ev.Query = splitURI(uri)
	ev.Timestamp = parseTimeAny(lc, "@timestamp", "timestamp", "ts", "time", "start_time", "startutc", "time_local", "time_iso8601")
	if ev.SourceIP == "" {
		return nil, false
	}
	return ev, true
}

// ── small value helpers ──────────────────────────────────────────────────

func splitURI(u string) (string, string) {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i], u[i+1:]
	}
	return u, ""
}

func pickNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[strings.ToLower(k)] = s
		}
	}
	return out
}

// timeFromNumber converts unix seconds (optionally fractional) to time.Time.
func timeFromNumber(v any) time.Time {
	switch tv := v.(type) {
	case json.Number:
		f, err := tv.Float64()
		if err != nil {
			return time.Time{}
		}
		sec := int64(f)
		nsec := int64((f - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC()
	case float64:
		sec := int64(tv)
		nsec := int64((tv - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC()
	}
	return time.Time{}
}

var timeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.000Z",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05",
	"02/Jan/2006:15:04:05 -0700", // nginx time_local
	"02/Jan/2006:15:04:05",
	time.RFC1123Z,
	time.RFC1123,
}

func parseTimeAny(m map[string]any, keys ...string) time.Time {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		if t := timeFromNumber(v); !t.IsZero() {
			return t
		}
		if s, ok := v.(string); ok && s != "" {
			if t, err := parseTimeFlexible(s); err == nil {
				return t
			}
		}
	}
	return time.Now().UTC()
}

func parseTimeFlexible(s string) (time.Time, error) {
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	// nginx time_local without timezone
	if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", s+" +0000"); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unparseable time %q", s)
}

// EscapePath decodes percent-encoding for recon-path matching helpers used by
// the correlator; exported here so both packages share one implementation.
func EscapePath(p string) string {
	if dec, err := url.PathUnescape(p); err == nil {
		return dec
	}
	return p
}
