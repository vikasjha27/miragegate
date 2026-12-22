// Package stix builds STIX 2.1 threat-intelligence bundles from correlated
// MirageGate actor data. The output is a spec-valid bundle containing:
//
//   - one indicator per actor (STIX pattern over the actor's proxy IPs),
//   - ipv4-addr STOs for every linked proxy IP,
//   - user-agent STOs for every observed User-Agent,
//   - one observed-data object referencing the STOs above.
//
// Object IDs are UUIDv4 per the STIX 2.1 identifier requirements.
package stix

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// SpecVersion is the STIX specification version emitted.
const SpecVersion = "2.1"

// ActorData is the correlated-actor input used to build a bundle.
type ActorData struct {
	ActorKey      string
	IPs           []string
	UserAgents    []string
	FirstSeen     time.Time
	LastSeen      time.Time
	ObservedCount int
	Score         int
	Status        string
	TopPath       string
	// Confirmed marks canary-confirmed actors (v1.4.0 threat feed): the
	// indicator description calls out the instant confirmation.
	Confirmed bool
}

// Bundle is a STIX 2.1 bundle.
type Bundle struct {
	Type        string    `json:"type"`
	ID          string    `json:"id"`
	SpecVersion string    `json:"spec_version"`
	Created     time.Time `json:"created"`
	Modified    time.Time `json:"modified"`
	Objects     []any     `json:"objects"`
}

// Indicator is a STIX 2.1 indicator SDO.
type Indicator struct {
	Type           string    `json:"type"`
	SpecVersion    string    `json:"spec_version"`
	ID             string    `json:"id"`
	Created        time.Time `json:"created"`
	Modified       time.Time `json:"modified"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	IndicatorTypes []string  `json:"indicator_types"`
	Pattern        string    `json:"pattern"`
	PatternType    string    `json:"pattern_type"`
	ValidFrom      time.Time `json:"valid_from"`
}

// IPv4Addr is a STIX 2.1 ipv4-addr SCO.
type IPv4Addr struct {
	Type        string `json:"type"`
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	Value       string `json:"value"`
}

// UserAgent is a STIX 2.1 user-agent SCO.
type UserAgent struct {
	Type        string `json:"type"`
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	Value       string `json:"value"`
}

// ObservedData is a STIX 2.1 observed-data SDO.
type ObservedData struct {
	Type           string    `json:"type"`
	SpecVersion    string    `json:"spec_version"`
	ID             string    `json:"id"`
	Created        time.Time `json:"created"`
	Modified       time.Time `json:"modified"`
	FirstObserved  time.Time `json:"first_observed"`
	LastObserved   time.Time `json:"last_observed"`
	NumberObserved int       `json:"number_observed"`
	ObjectRefs     []string  `json:"object_refs"`
}

// Build assembles a STIX 2.1 bundle for one correlated actor. now stamps
// created/modified on every SDO.
func Build(a ActorData, now time.Time) *Bundle {
	now = now.UTC()
	objects := make([]any, 0, len(a.IPs)+len(a.UserAgents)+2)
	refs := make([]string, 0, len(a.IPs)+len(a.UserAgents))

	for _, ip := range a.IPs {
		sco := IPv4Addr{
			Type:        "ipv4-addr",
			SpecVersion: SpecVersion,
			ID:          objectID("ipv4-addr"),
			Value:       ip,
		}
		objects = append(objects, sco)
		refs = append(refs, sco.ID)
	}

	for _, ua := range a.UserAgents {
		sco := UserAgent{
			Type:        "user-agent",
			SpecVersion: SpecVersion,
			ID:          objectID("user-agent"),
			Value:       ua,
		}
		objects = append(objects, sco)
		refs = append(refs, sco.ID)
	}

	if len(a.IPs) > 0 {
		parts := make([]string, 0, len(a.IPs))
		for _, ip := range a.IPs {
			parts = append(parts, fmt.Sprintf("ipv4-addr:value = '%s'", ip))
		}
		ind := Indicator{
			Type:           "indicator",
			SpecVersion:    SpecVersion,
			ID:             objectID("indicator"),
			Created:        now,
			Modified:       now,
			Name:           fmt.Sprintf("MirageGate cross-IP actor %s", shortKey(a.ActorKey)),
			Description:    actorDescription(a),
			IndicatorTypes: []string{"malicious-activity"},
			Pattern:        "[" + strings.Join(parts, " OR ") + "]",
			PatternType:    "stix",
			ValidFrom:      a.FirstSeen.UTC(),
		}
		objects = append(objects, ind)
	}

	if len(refs) > 0 {
		od := ObservedData{
			Type:           "observed-data",
			SpecVersion:    SpecVersion,
			ID:             objectID("observed-data"),
			Created:        now,
			Modified:       now,
			FirstObserved:  a.FirstSeen.UTC(),
			LastObserved:   a.LastSeen.UTC(),
			NumberObserved: a.ObservedCount,
			ObjectRefs:     refs,
		}
		objects = append(objects, od)
	}

	return &Bundle{
		Type:        "bundle",
		ID:          objectID("bundle"),
		SpecVersion: SpecVersion,
		Created:     now,
		Modified:    now,
		Objects:     objects,
	}
}

// objectID renders a spec-valid STIX identifier: <type>--<uuidv4>.
func objectID(stixType string) string {
	return stixType + "--" + uuid.New().String()
}

// actorDescription renders the indicator description shared by Build and
// BuildFeed. Canary-confirmed actors (v1.4.0) call out the instant
// confirmation up front — TIP consumers triage those first.
func actorDescription(a ActorData) string {
	prefix := ""
	if a.Confirmed {
		prefix = "Canary-confirmed autonomous AI actor. "
	}
	return fmt.Sprintf("%sActor correlated by MirageGate from rotating proxy IPs. Behavioral score %d/100, status %q, %d requests observed, top target %q.",
		prefix, a.Score, a.Status, a.ObservedCount, a.TopPath)
}

// feedNamespace is the UUIDv5 namespace for deterministic feed SCO ids.
var feedNamespace = uuid.NameSpaceOID

// stableSCO renders the deterministic STIX identifier STIX 2.1 requires for
// Cyber Observable Objects: <type>--<uuidv5(value)>. Identical values yield
// identical ids across polls, so MISP/OpenCTI/Sentinel ingestors dedupe and
// correlate feed updates instead of duplicating IOCs.
func stableSCO(stixType, value string) string {
	return stixType + "--" + uuid.NewSHA1(feedNamespace, []byte(value)).String()
}

// BuildFeed assembles ONE aggregated STIX 2.1 bundle across many actors —
// the v1.4.0 live threat feed (GET /api/v1/feeds/stix) that external SIEMs
// and TIPs poll continuously.
//
// Differences from per-actor Build:
//
//   - Cyber Observable Objects (ipv4-addr, user-agent) are DEDUPLICATED
//     across actors (rotating-proxy pools share infrastructure) and carry
//     deterministic uuidv5 ids per value, as the STIX 2.1 spec requires for
//     SCOs — repeated polls therefore produce stable, correlatable ids.
//   - Every actor contributes its own indicator + observed-data referencing
//     that actor's SCOs; canary-confirmed actors are marked in the
//     indicator description.
func BuildFeed(actors []ActorData, now time.Time) *Bundle {
	now = now.UTC()
	objects := make([]any, 0, len(actors)*2)
	ipIDs := make(map[string]string)
	uaIDs := make(map[string]string)

	scoIP := func(ip string) string {
		if id, ok := ipIDs[ip]; ok {
			return id
		}
		id := stableSCO("ipv4-addr", ip)
		ipIDs[ip] = id
		objects = append(objects, IPv4Addr{
			Type: "ipv4-addr", SpecVersion: SpecVersion, ID: id, Value: ip,
		})
		return id
	}
	scoUA := func(ua string) string {
		if id, ok := uaIDs[ua]; ok {
			return id
		}
		id := stableSCO("user-agent", ua)
		uaIDs[ua] = id
		objects = append(objects, UserAgent{
			Type: "user-agent", SpecVersion: SpecVersion, ID: id, Value: ua,
		})
		return id
	}

	for _, a := range actors {
		refs := make([]string, 0, len(a.IPs)+len(a.UserAgents)+1)
		for _, ip := range a.IPs {
			refs = append(refs, scoIP(ip))
		}
		for _, ua := range a.UserAgents {
			refs = append(refs, scoUA(ua))
		}

		if len(a.IPs) > 0 {
			parts := make([]string, 0, len(a.IPs))
			for _, ip := range a.IPs {
				parts = append(parts, fmt.Sprintf("ipv4-addr:value = '%s'", ip))
			}
			ind := Indicator{
				Type:           "indicator",
				SpecVersion:    SpecVersion,
				ID:             objectID("indicator"),
				Created:        now,
				Modified:       now,
				Name:           fmt.Sprintf("MirageGate %s actor %s", confirmedLabel(a.Confirmed), shortKey(a.ActorKey)),
				Description:    actorDescription(a),
				IndicatorTypes: []string{"malicious-activity"},
				Pattern:        "[" + strings.Join(parts, " OR ") + "]",
				PatternType:    "stix",
				ValidFrom:      a.FirstSeen.UTC(),
			}
			objects = append(objects, ind)
			refs = append(refs, ind.ID)
		}

		if len(refs) > 0 {
			od := ObservedData{
				Type:           "observed-data",
				SpecVersion:    SpecVersion,
				ID:             objectID("observed-data"),
				Created:        now,
				Modified:       now,
				FirstObserved:  a.FirstSeen.UTC(),
				LastObserved:   a.LastSeen.UTC(),
				NumberObserved: a.ObservedCount,
				ObjectRefs:     refs,
			}
			objects = append(objects, od)
		}
	}

	return &Bundle{
		Type:        "bundle",
		ID:          objectID("bundle"),
		SpecVersion: SpecVersion,
		Created:     now,
		Modified:    now,
		Objects:     objects,
	}
}

func confirmedLabel(confirmed bool) string {
	if confirmed {
		return "canary-confirmed"
	}
	return "cross-IP"
}

func shortKey(key string) string {
	if len(key) > 12 {
		return key[:12]
	}
	return key
}
