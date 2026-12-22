package stix

import (
	"testing"
	"time"
)

// ── v1.4.0 aggregated threat feed ────────────────────────────────────────

func TestBuildFeedDedupesSharedIPs(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	shared := "203.0.113.10"

	bundle := BuildFeed([]ActorData{
		{
			ActorKey: "actor-one", IPs: []string{shared, "203.0.113.11"},
			UserAgents: []string{"python-requests/2.31.0"},
			FirstSeen:  now.Add(-time.Hour), LastSeen: now,
			ObservedCount: 50, Score: 90, Status: "blocked", Confirmed: true,
		},
		{
			ActorKey: "actor-two", IPs: []string{shared, "198.51.100.5"},
			UserAgents: []string{"python-requests/2.31.0"},
			FirstSeen:  now.Add(-2 * time.Hour), LastSeen: now,
			ObservedCount: 20, Score: 80, Status: "honeypot",
		},
	}, now)

	var ips, uas, indicators, observed int
	ipIDs := map[string]int{}
	for _, obj := range bundle.Objects {
		switch o := obj.(type) {
		case IPv4Addr:
			ips++
			ipIDs[o.ID]++
		case UserAgent:
			uas++
		case Indicator:
			indicators++
		case ObservedData:
			observed++
		}
	}
	// 3 unique IPs across 2 actors; 1 unique UA.
	if ips != 3 {
		t.Errorf("ipv4-addr SCOs = %d, want 3 (deduped)", ips)
	}
	if uas != 1 {
		t.Errorf("user-agent SCOs = %d, want 1 (deduped)", uas)
	}
	for id, n := range ipIDs {
		if n != 1 {
			t.Errorf("duplicate SCO id %s emitted %d times", id, n)
		}
	}
	if indicators != 2 || observed != 2 {
		t.Errorf("indicators = %d, observed-data = %d, want 2/2", indicators, observed)
	}
}

func TestBuildFeedStableSCOIDsAcrossPolls(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	actors := []ActorData{{
		ActorKey: "k1", IPs: []string{"203.0.113.10"},
		UserAgents: []string{"curl/8.4.0"},
		FirstSeen:  now, LastSeen: now, Score: 85,
	}}

	first := BuildFeed(actors, now)
	second := BuildFeed(actors, now.Add(time.Minute))

	collect := func(b *Bundle) map[string]string { // value → id
		m := map[string]string{}
		for _, obj := range b.Objects {
			switch o := obj.(type) {
			case IPv4Addr:
				m[o.Value] = o.ID
			case UserAgent:
				m[o.Value] = o.ID
			}
		}
		return m
	}
	a, bmap := collect(first), collect(second)
	if len(a) == 0 {
		t.Fatal("no SCOs collected")
	}
	for value, id := range a {
		if bmap[value] != id {
			t.Errorf("SCO id for %q unstable across polls: %s vs %s", value, id, bmap[value])
		}
		// STIX 2.1 deterministic SCO ids are uuidv5 — the version nibble is
		// the 15th character of the 36-char UUID suffix.
		if len(id) < 36 || id[len(id)-36+14] != '5' {
			t.Errorf("SCO id %q is not a uuidv5 identifier", id)
		}
	}
	// Bundle ids stay fresh per generation (SDOs use uuidv4).
	if first.ID == second.ID {
		t.Error("bundle id must differ per generation")
	}
}

func TestBuildFeedMarksCanaryConfirmed(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	bundle := BuildFeed([]ActorData{{
		ActorKey: "confirmed-actor", IPs: []string{"203.0.113.20"},
		FirstSeen: now, LastSeen: now, Score: 100, Status: "blocked", Confirmed: true,
	}}, now)

	var found, plain bool
	for _, obj := range bundle.Objects {
		if ind, ok := obj.(Indicator); ok {
			if ind.Name == "" {
				continue
			}
			if contains(ind.Name, "canary-confirmed") {
				found = true
			} else {
				plain = true
			}
			if !contains(ind.Description, "Canary-confirmed") {
				t.Errorf("confirmed indicator description missing callout: %q", ind.Description)
			}
		}
	}
	if !found {
		t.Error("no canary-confirmed indicator in feed")
	}
	if plain {
		t.Error("unexpected non-confirmed indicator alongside a confirmed actor")
	}
}

func TestBuildFeedEmptyActors(t *testing.T) {
	bundle := BuildFeed(nil, time.Now())
	if bundle.Type != "bundle" || bundle.SpecVersion != "2.1" {
		t.Errorf("empty feed bundle malformed: %+v", bundle)
	}
	if len(bundle.Objects) != 0 {
		t.Errorf("empty feed must have no objects, got %d", len(bundle.Objects))
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
