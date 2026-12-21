package model

import (
	"crypto/subtle"
	"net"
	"strings"
)

// RedTeamHeader is the request header carrying the red-team rotation secret.
// Authorized red teams running through rotating proxies tag their requests
// with X-Mirage-RedTeam: <shared secret> so suppression follows them across
// every egress IP (and through the proxy logs as http_x_mirage_redteam).
const RedTeamHeader = "x-mirage-redteam"

// Matches reports whether e falls inside the rule's scope. Scopes are OR-ed:
//   - the source IP falls inside any CIDRList entry (bare IPs allowed), OR
//   - the X-Mirage-RedTeam request header equals HeaderSecret.
//
// A rule with neither scope configured matches nothing (fail-safe: an
// unscoped rule can never mute the whole program).
func (r *SuppressionRule) Matches(e RequestEvent) bool {
	if r.HeaderSecret != "" {
		if v := e.Headers[RedTeamHeader]; v != "" &&
			subtle.ConstantTimeCompare([]byte(v), []byte(r.HeaderSecret)) == 1 {
			return true
		}
	}
	if strings.TrimSpace(r.CIDRList) != "" {
		ip := net.ParseIP(e.SourceIP)
		if ip != nil {
			for _, f := range strings.FieldsFunc(r.CIDRList, func(r rune) bool {
				return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t'
			}) {
				f = strings.TrimSpace(f)
				if f == "" {
					continue
				}
				if !strings.Contains(f, "/") {
					if p := net.ParseIP(f); p != nil && p.Equal(ip) {
						return true
					}
					continue
				}
				if _, n, err := net.ParseCIDR(f); err == nil && n.Contains(ip) {
					return true
				}
			}
		}
	}
	return false
}
