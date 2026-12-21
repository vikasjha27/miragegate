// Package forwarder implements MirageGate's asynchronous, bounded-queue SIEM
// log forwarding (v1.2.0):
//
//   - CEF over Syslog (TCP or UDP) — CEF:0|MirageGate|CoreEngine|1.2.0|…
//     compatible with Microsoft Sentinel, QRadar and ArcSight.
//   - JSON over HTTP/HTTPS webhook / HEC — Splunk HEC, Elastic, Sentinel
//     Data Collection Rules, with a configurable Authorization header and an
//     optional TLS skip-verify toggle.
//
// Structured events are emitted whenever an actor crosses the detection
// threshold, gets routed to the honeypot, or triggers a canary token. The
// queue is bounded: under SIEM outage the forwarder drops with a counter
// instead of backpressuring detection (same philosophy as log ingestion).
package forwarder

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// Version is the CEF product version reported in event headers.
const Version = "1.3.0"

// queueSize bounds the in-flight event queue.
const queueSize = 1024

// Config describes the enabled SIEM sinks.
type Config struct {
	CEFEnabled  bool   // forward CEF over syslog
	CEFAddr     string // "tcp://host:514" or "udp://host:514"
	HTTPEnabled bool   // forward JSON over HTTP/HTTPS
	HTTPURL     string // webhook / HEC endpoint
	HTTPAuth    string // full Authorization header value (secret)
	HTTPSkipTLS bool   // disable TLS certificate verification (lab only)
}

// AnySink reports whether at least one sink is fully configured.
func (c Config) AnySink() bool {
	return (c.CEFEnabled && c.CEFAddr != "") || (c.HTTPEnabled && c.HTTPURL != "")
}

// Event is one structured SIEM notification.
type Event struct {
	Timestamp time.Time
	Kind      string // detection | honeypot_route | canary | test
	ActorKey  string
	Score     int
	Status    string
	Confirmed bool
	IPs       []string
	Factors   []model.ScoreFactor
	BundleID  string
	SourceIP  string
	Path      string
	Detail    string
}

// jsonEvent is the wire shape posted to HTTP/HEC sinks.
type jsonEvent struct {
	Event     string              `json:"event"`
	Kind      string              `json:"kind"`
	Timestamp time.Time           `json:"timestamp"`
	ActorKey  string              `json:"actor_key"`
	Score     int                 `json:"score"`
	Status    string              `json:"status"`
	Confirmed bool                `json:"confirmed"`
	IPs       []string            `json:"ips"`
	Factors   []model.ScoreFactor `json:"factors,omitempty"`
	BundleID  string              `json:"bundle_id,omitempty"`
	SourceIP  string              `json:"source_ip,omitempty"`
	Path      string              `json:"path,omitempty"`
	Detail    string              `json:"detail,omitempty"`
}

func (e Event) toJSON() jsonEvent {
	return jsonEvent{
		Event:     "miragegate." + e.Kind,
		Kind:      e.Kind,
		Timestamp: e.Timestamp,
		ActorKey:  e.ActorKey,
		Score:     e.Score,
		Status:    e.Status,
		Confirmed: e.Confirmed,
		IPs:       e.IPs,
		Factors:   e.Factors,
		BundleID:  e.BundleID,
		SourceIP:  e.SourceIP,
		Path:      e.Path,
		Detail:    e.Detail,
	}
}

// SinkResult is one sink's verdict from a connectivity test.
type SinkResult struct {
	Sink   string `json:"sink"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Stats snapshots the forwarder counters.
type Stats struct {
	Emitted   int64 `json:"emitted"`
	Dropped   int64 `json:"dropped"`
	CEFSent   int64 `json:"cef_sent"`
	CEFError  int64 `json:"cef_error"`
	HTTPSent  int64 `json:"http_sent"`
	HTTPError int64 `json:"http_error"`
}

// Forwarder is the asynchronous bounded-queue SIEM forwarder.
type Forwarder struct {
	mu       sync.RWMutex
	cfg      Config
	cef      *SyslogSink
	http     *HTTPSink
	queue    chan Event
	quit     chan struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
	logf     func(format string, args ...any)

	emitted  atomic.Int64
	dropped  atomic.Int64
	cefSent  atomic.Int64
	cefErr   atomic.Int64
	httpSent atomic.Int64
	httpErr  atomic.Int64
}

// New builds a forwarder from cfg (sinks are created lazily/validly here).
func New(cfg Config, logf func(string, ...any)) (*Forwarder, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	f := &Forwarder{
		cfg:   cfg,
		queue: make(chan Event, queueSize),
		quit:  make(chan struct{}),
		logf:  logf,
	}
	if err := f.buildSinksLocked(); err != nil {
		return nil, err
	}
	return f, nil
}

// buildSinksLocked (re)creates sinks from f.cfg. Caller holds the write lock.
func (f *Forwarder) buildSinksLocked() error {
	// Retire old sinks.
	if f.cef != nil {
		f.cef.Close()
		f.cef = nil
	}
	f.http = nil

	cfg := f.cfg
	if cfg.CEFEnabled && cfg.CEFAddr != "" {
		sink, err := NewSyslogSink(cfg.CEFAddr, f.logf)
		if err != nil {
			return err
		}
		f.cef = sink
	}
	if cfg.HTTPEnabled && cfg.HTTPURL != "" {
		f.http = NewHTTPSink(cfg.HTTPURL, cfg.HTTPAuth, cfg.HTTPSkipTLS)
	}
	return nil
}

// Start launches the delivery worker.
func (f *Forwarder) Start() {
	f.wg.Add(1)
	go f.worker()
}

// SetConfig replaces the sink configuration at runtime (settings panel).
func (f *Forwarder) SetConfig(cfg Config) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cfg = cfg
	if err := f.buildSinksLocked(); err != nil {
		f.logf("forwarder: sink reconfiguration failed: %v", err)
	}
}

// Config returns the active configuration.
func (f *Forwarder) Config() Config {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cfg
}

// AnySinkEnabled reports whether at least one sink is configured.
func (f *Forwarder) AnySinkEnabled() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cfg.AnySink()
}

// Emit queues one event for delivery. It NEVER blocks: when the bounded
// queue is full the event is dropped and counted. Returns false if dropped.
func (f *Forwarder) Emit(e Event) bool {
	if !f.AnySinkEnabled() {
		return true // nothing configured — silent no-op success
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	select {
	case f.queue <- e:
		f.emitted.Add(1)
		return true
	default:
		n := f.dropped.Add(1)
		f.logf("forwarder: queue full, dropped %s event (total dropped=%d)", e.Kind, n)
		return false
	}
}

// Stats returns a counter snapshot.
func (f *Forwarder) Stats() Stats {
	return Stats{
		Emitted:   f.emitted.Load(),
		Dropped:   f.dropped.Load(),
		CEFSent:   f.cefSent.Load(),
		CEFError:  f.cefErr.Load(),
		HTTPSent:  f.httpSent.Load(),
		HTTPError: f.httpErr.Load(),
	}
}

// Dropped returns the total drop count.
func (f *Forwarder) Dropped() int64 { return f.dropped.Load() }

// worker drains the queue until Stop, then best-effort drains the remainder.
func (f *Forwarder) worker() {
	defer f.wg.Done()
	for {
		select {
		case ev := <-f.queue:
			f.deliver(ev)
		case <-f.quit:
			for {
				select {
				case ev := <-f.queue:
					f.deliver(ev)
				default:
					return
				}
			}
		}
	}
}

// deliver pushes one event through the configured sinks.
func (f *Forwarder) deliver(ev Event) {
	f.mu.RLock()
	cefSink, httpSink := f.cef, f.http
	f.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if cefSink != nil {
		line := FrameSyslog(FormatCEF(ev), ev.Timestamp, syslogSeverity(ev))
		if err := cefSink.Send(ctx, line); err != nil {
			f.cefErr.Add(1)
			f.logf("forwarder: CEF syslog delivery failed: %v", err)
		} else {
			f.cefSent.Add(1)
		}
	}
	if httpSink != nil {
		payload, err := json.Marshal(ev.toJSON())
		if err != nil {
			f.logf("forwarder: json marshal failed: %v", err)
			return
		}
		status, err := httpSink.Send(ctx, payload)
		if err != nil {
			f.httpErr.Add(1)
			f.logf("forwarder: SIEM HTTP delivery failed (status %d): %v", status, err)
		} else {
			f.httpSent.Add(1)
		}
	}
}

// Test synchronously sends a synthetic event through every configured sink
// and returns per-sink verdicts (POST /api/v1/settings/test-siem).
func (f *Forwarder) Test(ctx context.Context) []SinkResult {
	f.mu.RLock()
	cefSink, httpSink := f.cef, f.http
	f.mu.RUnlock()

	test := Event{
		Timestamp: time.Now().UTC(),
		Kind:      "test",
		ActorKey:  "0000000000000000000000000000000000000000000000000000000000000000",
		Score:     99,
		Status:    "test",
		IPs:       []string{"203.0.113.198"},
		Detail:    "MirageGate SIEM connectivity test — safe to discard",
	}

	var results []SinkResult
	if cefSink != nil {
		line := FrameSyslog(FormatCEF(test), test.Timestamp, syslogSeverity(test))
		if err := cefSink.Send(ctx, line); err != nil {
			results = append(results, SinkResult{Sink: "cef", OK: false, Detail: err.Error()})
		} else {
			results = append(results, SinkResult{Sink: "cef", OK: true,
				Detail: "CEF syslog frame delivered (firewall/SIEM must accept it)"})
		}
	}
	if httpSink != nil {
		payload, err := json.Marshal(test.toJSON())
		if err != nil {
			results = append(results, SinkResult{Sink: "http", OK: false, Detail: err.Error()})
		} else {
			status, err := httpSink.Send(ctx, payload)
			if err != nil {
				results = append(results, SinkResult{Sink: "http", OK: false,
					Detail: fmt.Sprintf("HTTP %d: %v", status, err)})
			} else {
				results = append(results, SinkResult{Sink: "http", OK: true,
					Detail: fmt.Sprintf("HTTP %d from %s", status, httpSink.url)})
			}
		}
	}
	return results
}

// Stop signals shutdown, waits up to 5s for the worker to drain, then closes
// sinks.
func (f *Forwarder) Stop() {
	f.stopOnce.Do(func() { close(f.quit) })
	done := make(chan struct{})
	go func() {
		f.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		f.logf("forwarder: shutdown timed out draining the queue")
	}
	f.mu.Lock()
	if f.cef != nil {
		f.cef.Close()
		f.cef = nil
	}
	f.mu.Unlock()
}
