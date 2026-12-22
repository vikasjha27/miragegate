package reactor

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

// ── v1.4.0 ForwardAuth enforcement snapshot ──────────────────────────────

func newForwardAuthEngine(t *testing.T) (*Engine, store.StateStore) {
	t.Helper()
	st, err := store.NewSQLite(":memory:", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng := NewEngine(ModeObserve, st, filepath.Join(t.TempDir(), "map"), "", "", nil)
	return eng, st
}

func TestForwardAuthActionVerdicts(t *testing.T) {
	eng, st := newForwardAuthEngine(t)
	now := time.Now().UTC()

	if err := st.UpsertActor(&model.Actor{
		Key: "drill-blocked", FirstSeen: now, LastSeen: now, Score: 95,
		Status: model.StatusBlocked, IPs: []string{"203.0.113.10", "203.0.113.11"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertActor(&model.Actor{
		Key: "drill-honeypot", FirstSeen: now, LastSeen: now, Score: 100,
		Status: model.StatusHoneypot, IPs: []string{"198.51.100.7"}, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertActor(&model.Actor{
		Key: "quiet-observer", FirstSeen: now, LastSeen: now, Score: 10,
		Status: model.StatusObserved, IPs: []string{"192.0.2.50"},
	}); err != nil {
		t.Fatal(err)
	}

	eng.PrimeEnforcement()

	cases := []struct {
		name     string
		ip       string
		actorKey string
		wantAct  string
		wantKey  string
	}{
		{"blocked IP → block", "203.0.113.10", "", ActionBlock, "drill-blocked"},
		{"blocked IP rotation still blocks", "203.0.113.11", "", ActionBlock, "drill-blocked"},
		{"honeypot IP → honeypot", "198.51.100.7", "", ActionHoneypot, "drill-honeypot"},
		{"actor key beats any IP", "", "drill-honeypot", ActionHoneypot, "drill-honeypot"},
		{"unknown actor key falls through to IP", "203.0.113.10", "nope", ActionBlock, "drill-blocked"},
		{"clean IP → allow", "192.0.2.50", "", ActionAllow, ""},
		{"unknown IP → allow", "203.0.114.1", "", ActionAllow, ""},
		{"empty inputs → allow", "", "", ActionAllow, ""},
	}
	for _, tc := range cases {
		action, key := eng.ForwardAuthAction(tc.ip, tc.actorKey)
		if action != tc.wantAct || key != tc.wantKey {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.name, action, key, tc.wantAct, tc.wantKey)
		}
	}
}

func TestForwardAuthUpdatesWithPolicyAndManualActions(t *testing.T) {
	eng, st := newForwardAuthEngine(t)
	now := time.Now().UTC()
	if err := st.UpsertActor(&model.Actor{
		Key: "actor-x", FirstSeen: now, LastSeen: now, Score: 90,
		Status: model.StatusObserved, IPs: []string{"203.0.113.20"},
	}); err != nil {
		t.Fatal(err)
	}
	eng.PrimeEnforcement()

	// Observed → allow.
	if action, _ := eng.ForwardAuthAction("203.0.113.20", ""); action != ActionAllow {
		t.Fatalf("observed actor must allow, got %q", action)
	}

	// Manual block → block verdict + actor key propagation.
	if _, err := eng.ApplyManualAction("actor-x", "block"); err != nil {
		t.Fatal(err)
	}
	action, key := eng.ForwardAuthAction("203.0.113.20", "")
	if action != ActionBlock || key != "actor-x" {
		t.Errorf("after manual block: (%q, %q)", action, key)
	}

	// Policy re-evaluation (mode flip) keeps the snapshot in sync.
	eng.SetMode(ModeHoneypot)
	if _, err := eng.ApplyPolicy(75, nil); err != nil {
		t.Fatal(err)
	}
	if action, _ := eng.ForwardAuthAction("203.0.113.20", ""); action != ActionHoneypot {
		t.Errorf("after honeypot policy: got %q, want honeypot", action)
	}

	// Clear → back to allow.
	if _, err := eng.ApplyManualAction("actor-x", "clear"); err != nil {
		t.Fatal(err)
	}
	if action, _ := eng.ForwardAuthAction("203.0.113.20", ""); action != ActionAllow {
		t.Errorf("after clear: got %q, want allow", action)
	}
}

func TestForwardAuthDetectionFlowBlocksImmediately(t *testing.T) {
	eng, st := newForwardAuthEngine(t)
	eng.SetMode(ModeBlock)
	now := time.Now().UTC()
	if err := st.UpsertActor(&model.Actor{
		Key: "detected-actor", FirstSeen: now, LastSeen: now, Score: 40,
		Status: model.StatusObserved, IPs: []string{"203.0.113.30"},
	}); err != nil {
		t.Fatal(err)
	}
	eng.PrimeEnforcement()

	// A detection crossing the threshold in block mode must be enforceable
	// by the very next ForwardAuth subrequest — no file reload involved.
	eng.Handle(model.Detection{
		ActorKey: "detected-actor", Score: 90, Status: model.StatusBlocked,
		IPs: []string{"203.0.113.30"}, Timestamp: time.Now().UTC(),
	})

	action, key := eng.ForwardAuthAction("203.0.113.30", "")
	if action != ActionBlock || key != "detected-actor" {
		t.Errorf("after detection: (%q, %q), want (block, detected-actor)", action, key)
	}
}
