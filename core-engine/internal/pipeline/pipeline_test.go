package pipeline

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/forwarder"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/notifier"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

type sink struct {
	mu   sync.Mutex
	hits int
	body string
}

func (s *sink) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		s.mu.Lock()
		s.hits++
		s.body = string(buf[:n])
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}
}

func (s *sink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

func waitForHits(t *testing.T, s *sink, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for s.count() < n && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}

// buildFanout wires a full fanout over httptest-backed SIEM + alert sinks.
func buildFanout(t *testing.T) (*Fanout, *sink, *sink) {
	t.Helper()
	st, err := store.NewSQLite(":memory:", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	siemSink := &sink{}
	siemSrv := httptest.NewServer(siemSink.handler())
	t.Cleanup(siemSrv.Close)

	alertSink := &sink{}
	alertSrv := httptest.NewServer(alertSink.handler())
	t.Cleanup(alertSrv.Close)

	fwd, err := forwarder.New(forwarder.Config{HTTPEnabled: true, HTTPURL: siemSrv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fwd.Start()
	t.Cleanup(fwd.Stop)

	ntf := notifier.New(notifier.Config{
		GenericURL:        alertSrv.URL,
		NotifyOnConfirmed: true,
		NotifyOnCanary:    true,
	}, nil)
	ntf.Start()
	t.Cleanup(ntf.Stop)

	engine := reactor.NewEngine(reactor.ModeObserve, st, filepath.Join(t.TempDir(), "map"), "", "", nil)
	return New(engine, fwd, ntf), siemSink, alertSink
}

func TestFanoutNormalDetectionReachesAllSinks(t *testing.T) {
	p, siemSink, alertSink := buildFanout(t)

	p.Handle(model.Detection{
		ActorKey: "k1", Score: 90, Status: "observed",
		IPs: []string{"203.0.113.1"}, BundleID: "b1",
		Timestamp: time.Now().UTC(),
	})

	waitForHits(t, siemSink, 1)
	waitForHits(t, alertSink, 1)
	if siemSink.count() != 1 || alertSink.count() != 1 {
		t.Errorf("siem hits = %d, alert hits = %d, want 1/1", siemSink.count(), alertSink.count())
	}
	if !strings.Contains(siemSink.body, "miragegate.detection") {
		t.Errorf("siem body = %s", siemSink.body)
	}
	if !strings.Contains(alertSink.body, `"kind":"confirmed"`) {
		t.Errorf("alert body = %s", alertSink.body)
	}
}

func TestFanoutCanaryDetectionMapsKinds(t *testing.T) {
	p, siemSink, alertSink := buildFanout(t)

	p.Handle(model.Detection{
		ActorKey: "k2", Score: 100, Status: "observed", Confirmed: true,
		IPs: []string{"203.0.113.2"}, Timestamp: time.Now().UTC(),
	})

	waitForHits(t, siemSink, 1)
	waitForHits(t, alertSink, 1)
	if !strings.Contains(siemSink.body, "miragegate.canary") {
		t.Errorf("siem body = %s", siemSink.body)
	}
	if !strings.Contains(alertSink.body, `"kind":"canary"`) {
		t.Errorf("alert body = %s", alertSink.body)
	}
}

// TestFanoutSuppressedDetectionMutesExternalSinks is the v1.3.0 contract:
// an authorized red-team drill keeps internal recording (the engine ran) but
// NOTHING leaves the building.
func TestFanoutSuppressedDetectionMutesExternalSinks(t *testing.T) {
	p, siemSink, alertSink := buildFanout(t)

	p.Handle(model.Detection{
		ActorKey: "k3", Score: 90, Status: "observed",
		IPs:              []string{"203.0.113.3"},
		BundleID:         "b3",
		Timestamp:        time.Now().UTC(),
		Suppressed:       true,
		SuppressionLabel: "Authorized Red Team Drill",
	})

	// Give any (erroneous) delivery a chance to land, then assert silence.
	time.Sleep(400 * time.Millisecond)
	if n := siemSink.count(); n != 0 {
		t.Errorf("suppressed detection reached the SIEM sink %d times", n)
	}
	if n := alertSink.count(); n != 0 {
		t.Errorf("suppressed detection reached the alert sink %d times", n)
	}
}

func TestFanoutNilComponentsSafe(t *testing.T) {
	p := &Fanout{}                                      // no engine, no sinks
	p.Handle(model.Detection{ActorKey: "k", Score: 90}) // must not panic
}
