package stix

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// STIX type names may contain digits (e.g. ipv4-addr), so the type prefix
// allows [a-z0-9-].
var idPattern = regexp.MustCompile(`^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func sampleActor() ActorData {
	first := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	return ActorData{
		ActorKey:      "e9d1c0a46ee09dc7808c53612bb2e4c466deeb127ed022ca4442907a322a859f",
		IPs:           []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"},
		UserAgents:    []string{"python-requests/2.31.0"},
		FirstSeen:     first,
		LastSeen:      first.Add(time.Minute),
		ObservedCount: 42,
		Score:         90,
		Status:        "observed",
		TopPath:       "/v1/chat/completions",
	}
}

func TestBuildStructure(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	b := Build(sampleActor(), now)

	if b.Type != "bundle" || b.SpecVersion != "2.1" {
		t.Fatalf("bundle header wrong: type=%q spec=%q", b.Type, b.SpecVersion)
	}
	if !idPattern.MatchString(b.ID) {
		t.Errorf("bundle id not spec-valid: %q", b.ID)
	}
	if !b.Created.Equal(now) || !b.Modified.Equal(now) {
		t.Errorf("bundle timestamps = %v/%v, want %v", b.Created, b.Modified, now)
	}

	var indicators, ipv4, uas, observed int
	for _, obj := range b.Objects {
		data, err := json.Marshal(obj)
		if err != nil {
			t.Fatalf("marshal object: %v", err)
		}
		var probe struct {
			Type        string `json:"type"`
			ID          string `json:"id"`
			SpecVersion string `json:"spec_version"`
		}
		if err := json.Unmarshal(data, &probe); err != nil {
			t.Fatalf("unmarshal object: %v", err)
		}
		if probe.SpecVersion != "2.1" {
			t.Errorf("%s object missing spec_version 2.1", probe.Type)
		}
		if !idPattern.MatchString(probe.ID) {
			t.Errorf("%s id not spec-valid: %q", probe.Type, probe.ID)
		}
		switch probe.Type {
		case "indicator":
			indicators++
			var ind Indicator
			if err := json.Unmarshal(data, &ind); err != nil {
				t.Fatal(err)
			}
			for _, ip := range sampleActor().IPs {
				if !strings.Contains(ind.Pattern, "ipv4-addr:value = '"+ip+"'") {
					t.Errorf("indicator pattern missing IP %s: %s", ip, ind.Pattern)
				}
			}
			if ind.PatternType != "stix" {
				t.Errorf("pattern_type = %q", ind.PatternType)
			}
			if len(ind.IndicatorTypes) == 0 || ind.IndicatorTypes[0] != "malicious-activity" {
				t.Errorf("indicator_types = %v", ind.IndicatorTypes)
			}
			if !strings.HasPrefix(ind.Pattern, "[") || !strings.HasSuffix(ind.Pattern, "]") {
				t.Errorf("pattern not bracketed: %s", ind.Pattern)
			}
		case "ipv4-addr":
			ipv4++
		case "user-agent":
			uas++
		case "observed-data":
			observed++
			var od ObservedData
			if err := json.Unmarshal(data, &od); err != nil {
				t.Fatal(err)
			}
			if od.NumberObserved != 42 {
				t.Errorf("number_observed = %d", od.NumberObserved)
			}
			if len(od.ObjectRefs) != len(sampleActor().IPs)+1 {
				t.Errorf("object_refs = %v", od.ObjectRefs)
			}
			// every ref must resolve to an object in the bundle
			byID := map[string]bool{}
			for _, o := range b.Objects {
				raw, _ := json.Marshal(o)
				var p struct{ ID string }
				_ = json.Unmarshal(raw, &p)
				byID[p.ID] = true
			}
			for _, ref := range od.ObjectRefs {
				if !byID[ref] {
					t.Errorf("observed-data ref %s not present in bundle", ref)
				}
			}
		}
	}
	if indicators != 1 || ipv4 != 3 || uas != 1 || observed != 1 {
		t.Errorf("object census: indicators=%d ipv4=%d ua=%d observed=%d", indicators, ipv4, uas, observed)
	}
}

func TestBuildEmptyActor(t *testing.T) {
	b := Build(ActorData{ActorKey: "abc"}, time.Now())
	if b.Type != "bundle" || len(b.Objects) != 0 {
		t.Errorf("empty actor should yield a valid empty bundle: %+v", b)
	}
}

func TestObjectIDsAreUUIDs(t *testing.T) {
	for i := 0; i < 20; i++ {
		id := objectID("indicator")
		parts := strings.SplitN(id, "--", 2)
		if len(parts) != 2 {
			t.Fatalf("id format: %q", id)
		}
		if _, err := uuid.Parse(parts[1]); err != nil {
			t.Fatalf("id UUID invalid: %q (%v)", parts[1], err)
		}
	}
}

func TestBundleJSONRoundTrip(t *testing.T) {
	b := Build(sampleActor(), time.Now())
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	var back Bundle
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	if len(back.Objects) != len(b.Objects) {
		t.Errorf("round trip lost objects: %d vs %d", len(back.Objects), len(b.Objects))
	}
}
