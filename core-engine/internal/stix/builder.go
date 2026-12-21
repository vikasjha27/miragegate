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
			Type:        "indicator",
			SpecVersion: SpecVersion,
			ID:          objectID("indicator"),
			Created:     now,
			Modified:    now,
			Name:        fmt.Sprintf("MirageGate cross-IP actor %s", shortKey(a.ActorKey)),
			Description: fmt.Sprintf(
				"Actor correlated by MirageGate from rotating proxy IPs. Behavioral score %d/100, status %q, %d requests observed, top target %q.",
				a.Score, a.Status, a.ObservedCount, a.TopPath),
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

func shortKey(key string) string {
	if len(key) > 12 {
		return key[:12]
	}
	return key
}
