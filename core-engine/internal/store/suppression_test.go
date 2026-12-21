package store

import (
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── v1.3.0 red-team suppression persistence ──────────────────────────────

func newSuppStore(t *testing.T) StateStore {
	t.Helper()
	st, err := NewSQLite(":memory:", 10*time.Minute)
	if err != nil {
		t.Fatalf("NewSQLite: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestSuppressionRuleCRUD(t *testing.T) {
	st := newSuppStore(t)
	expires := time.Now().UTC().Add(4 * time.Hour)

	rules := []model.SuppressionRule{
		{
			ID: "rule-1", Label: "Q1 Drill", Enabled: true,
			Mode: model.SuppressionMuteAlerts, CIDRList: "203.0.113.0/24",
			HeaderSecret: "topsecret-drill", ExpiresAt: &expires,
			CreatedAt: time.Now().UTC(),
		},
		{
			ID: "rule-2", Label: "Bypass window", Enabled: false,
			Mode: model.SuppressionBypassAll, HeaderSecret: "s2",
			CreatedAt: time.Now().UTC(),
		},
	}
	for i := range rules {
		if err := st.CreateSuppressionRule(&rules[i]); err != nil {
			t.Fatalf("CreateSuppressionRule(%s): %v", rules[i].ID, err)
		}
	}

	got, err := st.ListSuppressionRules()
	if err != nil || len(got) != 2 {
		t.Fatalf("ListSuppressionRules = %d, %v", len(got), err)
	}
	byID := map[string]model.SuppressionRule{}
	for _, r := range got {
		byID[r.ID] = r
	}
	r1 := byID["rule-1"]
	if r1.Label != "Q1 Drill" || r1.Mode != model.SuppressionMuteAlerts ||
		r1.CIDRList != "203.0.113.0/24" || !r1.Enabled {
		t.Errorf("rule-1 round-trip mismatch: %+v", r1)
	}
	if r1.HeaderSecret != "topsecret-drill" {
		t.Errorf("header secret not persisted (must round-trip for matching): %q", r1.HeaderSecret)
	}
	if r1.ExpiresAt == nil || !r1.ExpiresAt.Equal(expires) {
		t.Errorf("expires_at round-trip mismatch: %v", r1.ExpiresAt)
	}
	if byID["rule-2"].ExpiresAt != nil {
		t.Error("rule-2 must have no expiry")
	}

	// Toggle rule-2 on.
	r2 := byID["rule-2"]
	r2.Enabled = true
	if err := st.UpdateSuppressionRule(&r2); err != nil {
		t.Fatalf("UpdateSuppressionRule: %v", err)
	}
	got, _ = st.ListSuppressionRules()
	for _, r := range got {
		if r.ID == "rule-2" && !r.Enabled {
			t.Error("toggle did not persist")
		}
		if r.ID == "rule-2" && r.HeaderSecret != "s2" {
			t.Error("update lost the header secret")
		}
	}

	if err := st.DeleteSuppressionRule("rule-1"); err != nil {
		t.Fatalf("DeleteSuppressionRule: %v", err)
	}
	got, _ = st.ListSuppressionRules()
	if len(got) != 1 || got[0].ID != "rule-2" {
		t.Errorf("delete did not persist: %+v", got)
	}
}

func TestSuppressionActiveSemantics(t *testing.T) {
	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(time.Hour)

	cases := []struct {
		name    string
		rule    model.SuppressionRule
		wantHit bool
	}{
		{"no expiry + enabled", model.SuppressionRule{Enabled: true, ExpiresAt: nil}, true},
		{"future expiry + enabled", model.SuppressionRule{Enabled: true, ExpiresAt: &future}, true},
		{"past expiry + enabled", model.SuppressionRule{Enabled: true, ExpiresAt: &past}, false},
		{"disabled + no expiry", model.SuppressionRule{Enabled: false}, false},
	}
	for _, tc := range cases {
		if got := tc.rule.SuppressionActive(time.Now().UTC()); got != tc.wantHit {
			t.Errorf("%s: active=%v want %v", tc.name, got, tc.wantHit)
		}
	}
}

func TestEventSuppressionRoundTrip(t *testing.T) {
	st := newSuppStore(t)
	base := time.Now().UTC()

	e := model.RequestEvent{
		ID: model.NewID(), Timestamp: base, SourceIP: "203.0.113.10",
		Method: "GET", Path: "/.env", Raw: `{"suppressed":true}`,
		Suppressed:       true,
		SuppressionLabel: "Q1 Drill",
	}
	if err := st.AddEvent("actor-s", e); err != nil {
		t.Fatalf("AddEvent: %v", err)
	}
	events, err := st.RecentEvents("actor-s", 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("RecentEvents = %d, %v", len(events), err)
	}
	if !events[0].Suppressed || events[0].SuppressionLabel != "Q1 Drill" {
		t.Errorf("event suppression provenance lost: %+v", events[0])
	}
}

func TestActorSuppressionRoundTrip(t *testing.T) {
	st := newSuppStore(t)
	now := time.Now().UTC()

	a := &model.Actor{
		Key: "actor-sup", FirstSeen: now, LastSeen: now, Score: 90,
		Status:           model.StatusObserved,
		Suppressed:       true,
		SuppressionLabel: "Q1 Drill",
	}
	if err := st.UpsertActor(a); err != nil {
		t.Fatalf("UpsertActor: %v", err)
	}
	got, ok := st.GetActor("actor-sup")
	if !ok {
		t.Fatal("GetActor: not found")
	}
	if !got.Suppressed || got.SuppressionLabel != "Q1 Drill" {
		t.Errorf("actor suppression provenance lost: %+v", got)
	}

	// Un-suppressed actors must round-trip as false (no zero-value bleed).
	b := &model.Actor{Key: "actor-plain", FirstSeen: now, LastSeen: now, Score: 10}
	if err := st.UpsertActor(b); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetActor("actor-plain")
	if got.Suppressed {
		t.Error("plain actor must not be marked suppressed")
	}
}
