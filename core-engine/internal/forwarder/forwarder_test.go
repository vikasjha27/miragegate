package forwarder

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

func testEvent(kind string) Event {
	return Event{
		Timestamp: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
		Kind:      kind,
		ActorKey:  "e9d1c0a46ee09dc7808c53612bb2e4c466deeb127ed022ca4442907a322a859f",
		Score:     90,
		Status:    "observed",
		Confirmed: kind == "canary",
		IPs:       []string{"203.0.113.10", "203.0.113.11"},
		Factors: []model.ScoreFactor{
			{ID: "llm_inference_cadence", Name: "LLM Inference Cadence", Points: 25},
		},
		BundleID: "2c5b76399c764a1b9c0d",
		Detail:   "test event",
	}
}

// ── CEF formatting ───────────────────────────────────────────────────────

func TestFormatCEFDetection(t *testing.T) {
	line := FormatCEF(testEvent("detection")) // score 90 → severity 10
	if !strings.HasPrefix(line, "CEF:0|MirageGate|CoreEngine|1.3.0|MG-100|Detection Threshold Crossed|10|") {
		t.Errorf("detection header wrong: %s", line[:90])
	}
	for _, want := range []string{
		"src=203.0.113.10",
		"suser=actor:e9d1c0a46ee0",
		"mgScore=90",
		"mgIPs=203.0.113.10,203.0.113.11",
		"mgFactors=llm_inference_cadence",
		"mgBundle=2c5b76399c764a1b9c0d",
		"cat=detection",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("CEF missing %q in: %s", want, line)
		}
	}
}

func TestFormatCEFSeverityScaling(t *testing.T) {
	cases := map[int]int{ // score → CEF severity
		95: 10, 90: 10, 80: 8, 75: 8, 60: 6, 40: 3,
	}
	for score, want := range cases {
		e := testEvent("detection")
		e.Score = score
		line := FormatCEF(e)
		parts := strings.SplitN(line, "|", 8)
		if len(parts) < 7 {
			t.Fatalf("score %d: malformed CEF: %s", score, line)
		}
		if parts[6] != itoa(want) {
			t.Errorf("score %d → severity %s, want %d", score, parts[6], want)
		}
	}
}

func TestFormatCEFClasses(t *testing.T) {
	canary := FormatCEF(testEvent("canary"))
	if !strings.Contains(canary, "MG-300|Canary Token Triggered|10|") {
		t.Errorf("canary class wrong: %s", canary)
	}
	honey := FormatCEF(testEvent("honeypot_route"))
	if !strings.Contains(honey, "MG-200|Actor Routed To Honeypot|7|") {
		t.Errorf("honeypot class wrong: %s", honey)
	}
	test := FormatCEF(testEvent("test"))
	if !strings.Contains(test, "MG-TEST|SIEM Connectivity Test|5|") {
		t.Errorf("test class wrong: %s", test)
	}
}

func TestCEFExtensionEscaping(t *testing.T) {
	e := testEvent("detection")
	e.Detail = "weird = value | with pipe\nand newline\rand CR"
	line := FormatCEF(e)
	// The raw detail must be escaped; unescaped separators would corrupt CEF.
	if !strings.Contains(line, `mgDetail=weird \= value \| with pipe\nand newline\rand CR`) {
		t.Errorf("escaping wrong:\n%s", line)
	}
	// Field count stays exact: count only UNESCAPED pipes (7 → 8 fields).
	// Escaped `\|` inside extensions must not add fields.
	fields := 1
	for i := 1; i < len(line); i++ {
		if line[i] == '|' && line[i-1] != '\\' {
			fields++
		}
	}
	if fields != 8 {
		t.Errorf("CEF field count = %d, want 8 (line: %s)", fields, line)
	}
}

func TestFrameSyslog(t *testing.T) {
	framed := FrameSyslog("CEF:0|A|B|1|X|Y|5|k=v", time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), 4)
	// facility 10 (security) * 8 + severity 4 = 84
	if !strings.HasPrefix(framed, "<84>1 2026-12-21T10:00:00Z miragegate-core miragegate - - - CEF:0|") {
		t.Errorf("syslog frame wrong: %s", framed)
	}
	// Severity is clamped into the RFC 5424 0–7 range.
	clamped := FrameSyslog("x", time.Now(), 10)
	if !strings.HasPrefix(clamped, "<87>1 ") {
		t.Errorf("severity clamp wrong: %s", clamped[:12])
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ── syslog sink delivery (TCP) ───────────────────────────────────────────

func TestSyslogSinkTCPDelivery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	received := make(chan string, 4)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			received <- scanner.Text()
		}
	}()

	sink, err := NewSyslogSink("tcp://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	line := FrameSyslog(FormatCEF(testEvent("canary")), time.Now(), 4)
	if err := sink.Send(context.Background(), line); err != nil {
		t.Fatalf("send: %v", err)
	}
	select {
	case got := <-received:
		if !strings.HasPrefix(got, "<84>1 ") || !strings.Contains(got, "MG-300") {
			t.Errorf("received wrong frame: %s", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for syslog frame")
	}
}

func TestParseSyslogAddr(t *testing.T) {
	if n, a, err := parseSyslogAddr("udp://1.2.3.4:514"); err != nil || n != "udp" || a != "1.2.3.4:514" {
		t.Errorf("udp parse = %q %q %v", n, a, err)
	}
	if n, _, err := parseSyslogAddr("host:514"); err != nil || n != "tcp" {
		t.Errorf("bare addr should default to tcp: %q %v", n, err)
	}
	if _, _, err := parseSyslogAddr("http://x:514"); err == nil {
		t.Error("unknown scheme should error")
	}
}

// ── bounded queue + drop counting ────────────────────────────────────────

func TestQueueBoundedDrops(t *testing.T) {
	f, err := New(Config{HTTPEnabled: true, HTTPURL: "http://127.0.0.1:1/unused"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// No worker started → the bounded queue fills, then drops.
	filled := 0
	for i := 0; i < queueSize; i++ {
		if !f.Emit(Event{Kind: "detection", ActorKey: "k"}) {
			break
		}
		filled++
	}
	if filled != queueSize {
		t.Fatalf("filled %d, want queueSize %d", filled, queueSize)
	}
	if f.Emit(Event{Kind: "detection", ActorKey: "k"}) {
		t.Error("emit past capacity should be dropped")
	}
	if f.Dropped() != 1 {
		t.Errorf("dropped = %d, want 1", f.Dropped())
	}
}

func TestEmitNoSinkConfigured(t *testing.T) {
	f, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Emit(Event{Kind: "detection"}) {
		t.Error("emit with no sinks should be a silent no-op success")
	}
}

// ── HTTP/HEC delivery + test endpoint ────────────────────────────────────

func TestHTTPDeliveryAndTestSink(t *testing.T) {
	var (
		mu      sync.Mutex
		bodies  []string
		authGot string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		mu.Lock()
		bodies = append(bodies, string(buf[:n]))
		authGot = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"text":0,"code":0}`)) // Splunk HEC shape
	}))
	defer srv.Close()

	f, err := New(Config{HTTPEnabled: true, HTTPURL: srv.URL, HTTPAuth: "Splunk hec-token-123"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.Start()
	defer f.Stop()

	// Live detection event → delivered as JSON.
	if !f.Emit(testEvent("detection")) {
		t.Fatal("emit dropped")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	nBodies := len(bodies)
	firstBody := ""
	if nBodies > 0 {
		firstBody = bodies[0]
	}
	auth := authGot
	mu.Unlock() // release BEFORE Test() — the handler needs this mutex

	if nBodies != 1 {
		t.Fatalf("bodies = %d, want 1", nBodies)
	}
	if auth != "Splunk hec-token-123" {
		t.Errorf("authorization header = %q", auth)
	}
	var payload jsonEvent
	if err := json.Unmarshal([]byte(firstBody), &payload); err != nil {
		t.Fatalf("payload not JSON: %v", err)
	}
	if payload.Event != "miragegate.detection" || payload.Score != 90 ||
		len(payload.IPs) != 2 || payload.BundleID == "" {
		t.Errorf("payload mismatch: %+v", payload)
	}

	// Test() endpoint path: synchronous verdict (test deliveries are
	// reported per-sink and do not inflate production counters).
	results := f.Test(context.Background())
	if len(results) != 1 || results[0].Sink != "http" || !results[0].OK {
		t.Errorf("Test() results = %+v", results)
	}
	stats := f.Stats()
	if stats.HTTPError != 0 || stats.HTTPSent != 1 || stats.Dropped != 0 {
		t.Errorf("stats = %+v", stats)
	}
}

func TestTestSinkFailureSurfaced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	f, _ := New(Config{HTTPEnabled: true, HTTPURL: srv.URL}, nil)
	results := f.Test(context.Background())
	if len(results) != 1 || results[0].OK {
		t.Fatalf("expected failing verdict, got %+v", results)
	}
	if !strings.Contains(results[0].Detail, "500") {
		t.Errorf("detail should surface the status: %q", results[0].Detail)
	}
}

func TestSetConfigSwapsSinks(t *testing.T) {
	f, _ := New(Config{}, nil)
	if f.AnySinkEnabled() {
		t.Error("empty config should have no sinks")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f.SetConfig(Config{HTTPEnabled: true, HTTPURL: srv.URL})
	if !f.AnySinkEnabled() {
		t.Error("SetConfig should enable the sink")
	}
	results := f.Test(context.Background())
	if len(results) != 1 || !results[0].OK {
		t.Errorf("results after SetConfig = %+v", results)
	}
}
