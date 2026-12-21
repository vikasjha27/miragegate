package forwarder

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// CEF header constants (v1.2.0). The header format is:
//
//	CEF:0|Vendor|Product|Version|EventClassID|Name|Severity|Extensions
//
// Compatible with Microsoft Sentinel, QRadar and ArcSight.
const (
	cefVendor  = "MirageGate"
	cefProduct = "CoreEngine"
	cefVersion = Version
)

// cefClass describes the CEF event class (ID, name, base severity).
type cefClass struct {
	id       string
	name     string
	severity int
}

var cefClasses = map[string]cefClass{
	"detection":      {"MG-100", "Detection Threshold Crossed", 8},
	"honeypot_route": {"MG-200", "Actor Routed To Honeypot", 7},
	"canary":         {"MG-300", "Canary Token Triggered", 10},
	"test":           {"MG-TEST", "SIEM Connectivity Test", 5},
}

// FormatCEF renders an Event as a CEF:0 line with escaped extensions.
func FormatCEF(e Event) string {
	cls, ok := cefClasses[e.Kind]
	if !ok {
		cls = cefClasses["detection"]
	}
	sev := cls.severity
	if e.Kind == "detection" {
		// Scale detection severity by behavioral score.
		switch {
		case e.Score >= 90:
			sev = 10
		case e.Score >= 75:
			sev = 8
		case e.Score >= 50:
			sev = 6
		default:
			sev = 3
		}
	}

	ext := []string{
		cefKV("rt", strconv.FormatInt(e.Timestamp.UnixMilli(), 10)),
		cefKV("src", firstNonEmpty(e.SourceIP, firstIP(e.IPs))),
		cefKV("dst", "miragegate-core"),
		cefKV("suser", "actor:"+shortKey(e.ActorKey)),
		cefKV("deviceExternalId", "miragegate-core"),
		cefKV("cat", e.Kind),
		cefKV("externalId", firstNonEmpty(e.BundleID, cls.id)),
		cefKV("msg", cefMessage(e, cls)),
		cefKV("mgActor", e.ActorKey),
		cefKV("mgScore", strconv.Itoa(e.Score)),
		cefKV("mgStatus", e.Status),
		cefKV("mgConfirmed", strconv.FormatBool(e.Confirmed)),
		cefKV("mgIPs", strings.Join(cap(e.IPs, 10), ",")),
		cefKV("mgFactors", factorIDs(e.Factors)),
		cefKV("mgBundle", e.BundleID),
		cefKV("mgPath", e.Path),
		cefKV("mgDetail", e.Detail),
	}

	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s",
		cefVendor, cefProduct, cefVersion, cls.id, cls.name, sev,
		strings.Join(ext, " "))
}

func cefKV(key, value string) string {
	return key + "=" + cefEscape(value)
}

// cefEscape applies the CEF extension escaping rules. Order matters:
// backslashes are escaped first; strings.Replacer performs a single pass so
// the backslashes introduced by later replacements are not double-escaped.
func cefEscape(v string) string {
	if v == "" {
		return ""
	}
	return strings.NewReplacer(
		`\`, `\\`,
		`|`, `\|`,
		`=`, `\=`,
		"\n", `\n`,
		"\r", `\r`,
	).Replace(v)
}

func cefMessage(e Event, cls cefClass) string {
	switch e.Kind {
	case "canary":
		return fmt.Sprintf("MirageGate CANARY triggered for actor %s: %s",
			shortKey(e.ActorKey), e.Detail)
	case "honeypot_route":
		return fmt.Sprintf("MirageGate actor %s routed to honeypot decoy surface (score=%d)",
			shortKey(e.ActorKey), e.Score)
	case "test":
		return "MirageGate SIEM connectivity test event — safe to discard"
	default:
		return fmt.Sprintf("MirageGate actor %s crossed detection threshold (score=%d, status=%s)",
			shortKey(e.ActorKey), e.Score, e.Status)
	}
}

func factorIDs(factors []model.ScoreFactor) string {
	ids := make([]string, 0, len(factors))
	for _, f := range factors {
		ids = append(ids, f.ID)
	}
	return strings.Join(ids, ",")
}

func firstIP(ips []string) string {
	if len(ips) == 0 {
		return ""
	}
	return ips[0]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func cap(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func shortKey(key string) string {
	if len(key) > 12 {
		return key[:12]
	}
	return key
}

// syslogSeverity maps an event to an RFC 5424 severity (0-7).
func syslogSeverity(e Event) int {
	switch e.Kind {
	case "canary":
		return 4 // warning
	case "test":
		return 6 // information
	default:
		return 4 // warning
	}
}

// FrameSyslog wraps a CEF line in an RFC 5424 syslog frame.
// Facility 10 (security/authorization), version 1, no structured data.
func FrameSyslog(cefLine string, eventTime time.Time, severity int) string {
	if severity > 7 {
		severity = 7
	}
	if severity < 0 {
		severity = 0
	}
	pri := 10*8 + severity
	return fmt.Sprintf("<%d>1 %s miragegate-core miragegate - - - %s",
		pri, eventTime.UTC().Format(time.RFC3339), cefLine)
}
