package api

import (
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
)

func TestFormatAgoClampsNegativeDurations(t *testing.T) {
	// Future-dated events (clock skew, synthetic logs stamped ahead of the
	// wall clock) must render "just now" — never negative ages.
	future := time.Now().Add(5192 * time.Second)
	got := formatAgo(future)
	if got != "just now" {
		t.Errorf("formatAgo(future) = %q, want %q", got, "just now")
	}
	if strings.Contains(got, "-") {
		t.Errorf("negative age leaked into UI string: %q", got)
	}

	// One second in the future: still clamped.
	if got := formatAgo(time.Now().Add(time.Second)); got != "just now" {
		t.Errorf("formatAgo(+1s) = %q, want %q", got, "just now")
	}
}

func TestFormatAgoBuckets(t *testing.T) {
	cases := []struct {
		age  time.Duration
		want string
	}{
		{0, "0s ago"},
		{30 * time.Second, "30s ago"},
		{5 * time.Minute, "5m ago"},
		{3 * time.Hour, "3h ago"},
		{50 * time.Hour, "2d ago"},
	}
	for _, c := range cases {
		got := formatAgo(time.Now().Add(-c.age))
		if got != c.want {
			t.Errorf("formatAgo(-%v) = %q, want %q", c.age, got, c.want)
		}
	}
	if got := formatAgo(time.Time{}); got != "—" {
		t.Errorf("formatAgo(zero) = %q, want em dash", got)
	}
}

func TestPayloadDiffHighlightsChange(t *testing.T) {
	out := string(payloadDiff("q=1' OR '1'='1", "q=1' AND '1'='1"))
	if !strings.Contains(out, "line-through") {
		t.Error("diff missing removed-segment styling")
	}
	if !strings.Contains(out, "AND") {
		t.Error("diff missing added segment")
	}
	// Identical payloads: no false highlighting of a middle segment.
	same := string(payloadDiff("abc", "abc"))
	if strings.Contains(same, "line-through") {
		t.Error("identical payloads should not render a removal")
	}
}

func TestGroupMutationsPairsConsecutiveSamples(t *testing.T) {
	groups := groupMutations([]correlator.MutationSample{
		{Route: "/v1/chat/completions", Payload: "a"},
		{Route: "/other", Payload: "b"},
		{Route: "/v1/chat/completions", Payload: "c"},
	})
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2 (order of first appearance)", len(groups))
	}
	first := groups[0]
	if first.Route != "/v1/chat/completions" || len(first.Samples) != 2 {
		t.Fatalf("group 0 = %+v", first)
	}
	if first.Samples[0].PrevPayload != "" {
		t.Errorf("first sample prev = %q, want empty", first.Samples[0].PrevPayload)
	}
	if first.Samples[1].PrevPayload != "a" {
		t.Errorf("second sample prev = %q, want a", first.Samples[1].PrevPayload)
	}
	if groups[1].Samples[0].PrevPayload != "" {
		t.Errorf("other-route sample prev = %q, want empty", groups[1].Samples[0].PrevPayload)
	}
}
