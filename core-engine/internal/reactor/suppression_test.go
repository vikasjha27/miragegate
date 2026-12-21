package reactor

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

// TestSuppressedDetectionMutesExternalIntegrations is the v1.3.0 contract:
// an authorized red-team drill keeps internal enforcement state (actor map,
// status) but the signed webhook — and every other external integration the
// engine owns — stays silent.
func TestSuppressedDetectionMutesExternalIntegrations(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := store.NewSQLite(":memory:", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	eng := NewEngine(ModeObserve, st, filepath.Join(t.TempDir(), "map"), srv.URL, "s3cr3t", nil)

	// Suppressed detection: internal state updates, webhook stays muted.
	eng.Handle(model.Detection{
		ActorKey:         "drill-actor",
		Score:            95,
		Status:           model.StatusBlocked,
		IPs:              []string{"203.0.113.5"},
		Suppressed:       true,
		SuppressionLabel: "Q1 Authorized Drill",
		Timestamp:        time.Now().UTC(),
	})

	// Give any (erroneous) async dispatch time to land.
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("suppressed detection reached the webhook %d times, want 0", n)
	}

	// Control: a normal detection with the same wiring DOES dispatch.
	eng.Handle(model.Detection{
		ActorKey:  "normal-actor",
		Score:     95,
		Status:    model.StatusBlocked,
		IPs:       []string{"198.51.100.5"},
		Timestamp: time.Now().UTC(),
	})
	deadline = time.Now().Add(2 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("normal detection webhook hits = %d, want 1", n)
	}
}
