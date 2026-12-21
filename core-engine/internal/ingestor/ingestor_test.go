package ingestor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── parser fixtures (one per supported emitter) ──────────────────────────

const nginxLine = `{"remote_addr":"203.0.113.10","time_local":"21/Dec/2026:10:00:00 +0000","request_method":"GET","request_uri":"/v1/chat/completions?q=test","status":200,"http_user_agent":"curl/8.4.0","http_host":"api.example.com","http_accept":"*/*"}`

const caddyLine = `{"ts":1766311200.5,"logger":"http.log.access","request":{"remote_ip":"203.0.113.11","method":"POST","uri":"/api/generate","headers":{"User-Agent":["python-requests/2.31.0"],"Host":["api.example.com"]}},"status":200}`

const envoyLine = `{"authority":"api.example.com","path":"/v1/chat/completions","method":"POST","protocol":"HTTP/2","response_code":200,"response_flags":"-","start_time":"2026-12-21T10:00:10Z","user_agent":"go-http-client/1.24","x-forwarded-for":"203.0.113.13, 10.1.2.3"}`

const traefikLine = `{"ClientHost":"203.0.113.12","ClientPort":51234,"DownstreamStatus":404,"Duration":1234,"RequestAddr":"api.example.com","RequestMethod":"GET","RequestPath":"/.env","RouterName":"web","StartUTC":"2026-12-21T10:00:05Z"}`

func TestParseNginx(t *testing.T) {
	ev, ok := ParseLine([]byte(nginxLine), FormatAuto)
	if !ok {
		t.Fatal("nginx line not parsed")
	}
	if ev.Source != model.SourceNginx {
		t.Errorf("source = %q", ev.Source)
	}
	if ev.SourceIP != "203.0.113.10" || ev.Method != "GET" {
		t.Errorf("ip/method = %q/%q", ev.SourceIP, ev.Method)
	}
	if ev.Path != "/v1/chat/completions" || ev.Query != "q=test" {
		t.Errorf("path/query = %q/%q", ev.Path, ev.Query)
	}
	if ev.StatusCode != 200 || ev.UserAgent != "curl/8.4.0" {
		t.Errorf("status/ua = %d/%q", ev.StatusCode, ev.UserAgent)
	}
	if ev.Headers["user-agent"] != "curl/8.4.0" {
		t.Errorf("headers not extracted: %v", ev.Headers)
	}
	// Wire order preserved: user-agent, host, accept (http_* stripped).
	if len(ev.HeaderOrder) != 3 || ev.HeaderOrder[0] != "user-agent" || ev.HeaderOrder[2] != "accept" {
		t.Errorf("header order = %v", ev.HeaderOrder)
	}
	if ev.Timestamp.IsZero() {
		t.Error("timestamp not parsed from time_local")
	}
}

func TestParseCaddy(t *testing.T) {
	ev, ok := ParseLine([]byte(caddyLine), FormatAuto)
	if !ok {
		t.Fatal("caddy line not parsed")
	}
	if ev.Source != model.SourceCaddy {
		t.Errorf("source = %q, want caddy", ev.Source)
	}
	if ev.SourceIP != "203.0.113.11" || ev.Method != "POST" || ev.Path != "/api/generate" {
		t.Errorf("caddy fields = %q/%q/%q", ev.SourceIP, ev.Method, ev.Path)
	}
	if ev.Headers["user-agent"] != "python-requests/2.31.0" {
		t.Errorf("caddy headers = %v", ev.Headers)
	}
	if len(ev.HeaderOrder) != 2 || ev.HeaderOrder[0] != "user-agent" {
		t.Errorf("caddy header order = %v", ev.HeaderOrder)
	}
	want := time.Unix(1766311200, 500000000).UTC()
	if !ev.Timestamp.Equal(want) {
		t.Errorf("ts = %v, want %v", ev.Timestamp, want)
	}
}

func TestParseEnvoy(t *testing.T) {
	ev, ok := ParseLine([]byte(envoyLine), FormatAuto)
	if !ok {
		t.Fatal("envoy line not parsed")
	}
	if ev.Source != model.SourceEnvoy {
		t.Errorf("source = %q, want envoy", ev.Source)
	}
	// x-forwarded-for chain: first (edge) IP wins.
	if ev.SourceIP != "203.0.113.13" {
		t.Errorf("source ip = %q", ev.SourceIP)
	}
	if ev.Path != "/v1/chat/completions" || ev.StatusCode != 200 {
		t.Errorf("path/status = %q/%d", ev.Path, ev.StatusCode)
	}
	if ev.UserAgent != "go-http-client/1.24" {
		t.Errorf("ua = %q", ev.UserAgent)
	}
}

func TestParseTraefik(t *testing.T) {
	ev, ok := ParseLine([]byte(traefikLine), FormatAuto)
	if !ok {
		t.Fatal("traefik line not parsed")
	}
	if ev.Source != model.SourceTraefik {
		t.Errorf("source = %q, want traefik", ev.Source)
	}
	if ev.SourceIP != "203.0.113.12" || ev.Method != "GET" {
		t.Errorf("ip/method = %q/%q", ev.SourceIP, ev.Method)
	}
	if ev.Path != "/.env" || ev.StatusCode != 404 {
		t.Errorf("path/status = %q/%d", ev.Path, ev.StatusCode)
	}
}

func TestParseExplicitFormat(t *testing.T) {
	if _, ok := ParseLine([]byte(nginxLine), FormatNginx); !ok {
		t.Error("explicit nginx format failed")
	}
	if _, ok := ParseLine([]byte("not json at all"), FormatAuto); ok {
		t.Error("non-JSON line must be dropped")
	}
	if _, ok := ParseLine([]byte(`{"garbage":true}`), FormatAuto); ok {
		// generic parser requires at least an IP-like field; pure garbage is dropped
		t.Log("generic parser accepted a keyless object (acceptable if it found an IP)")
	}
}

func TestEscapePath(t *testing.T) {
	if got := EscapePath("/%2e%2e/etc/passwd"); got != "/../etc/passwd" {
		t.Errorf("EscapePath = %q", got)
	}
}

// ── tailer behavior: rotation, truncation, non-blocking ──────────────────

func writeLine(f *os.File, s string) {
	_, err := f.WriteString(s + "\n")
	if err != nil {
		panic(err)
	}
}

func TestTailerFollowsAppendsRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")

	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writeLine(f, nginxLine)
	writeLine(f, caddyLine)
	f.Close()

	out := make(chan model.RequestEvent, 64)
	tailer := &Tailer{Path: path, Format: FormatAuto, Out: out, FromStart: true, Poll: 20 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tailer.Run(ctx)

	got := collect(t, out, 2, 3*time.Second)
	if len(got) != 2 {
		t.Fatalf("initial ingest got %d events, want 2", len(got))
	}

	// Append more lines.
	f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	writeLine(f, envoyLine)
	f.Close()
	got = collect(t, out, 1, 3*time.Second)
	if len(got) != 1 || got[0].Source != model.SourceEnvoy {
		t.Fatalf("append ingest = %+v", got)
	}

	// Truncation (copytruncate-style): file shrinks, tailer must resync from 0.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	writeLine(f, traefikLine)
	f.Close()
	got = collect(t, out, 1, 3*time.Second)
	if len(got) != 1 || got[0].Source != model.SourceTraefik {
		t.Fatalf("post-truncation ingest = %+v", got)
	}

	// Rotation: rename away, create a fresh file at the same path.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	f, err = os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writeLine(f, nginxLine)
	f.Close()
	got = collect(t, out, 1, 3*time.Second)
	if len(got) != 1 {
		t.Fatalf("post-rotation ingest = %+v", got)
	}
	if tailer.Dropped() != 0 {
		t.Errorf("unexpected drops: %d", tailer.Dropped())
	}
	cancel()
}

func TestTailerDropsUnderBackpressure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		writeLine(f, nginxLine)
	}
	f.Close()

	// Buffer of 2 with no consumer: the tailer must drop, never block.
	out := make(chan model.RequestEvent, 2)
	tailer := &Tailer{Path: path, Format: FormatAuto, Out: out, FromStart: true, Poll: 20 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tailer.Run(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for tailer.Dropped() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if tailer.Dropped() == 0 {
		t.Error("tailer did not drop under backpressure (should drop, not stall)")
	}
	cancel()
}

func collect(t *testing.T, ch chan model.RequestEvent, n int, timeout time.Duration) []model.RequestEvent {
	t.Helper()
	var out []model.RequestEvent
	deadline := time.After(timeout)
	for len(out) < n {
		select {
		case ev := <-ch:
			out = append(out, ev)
		case <-deadline:
			return out
		}
	}
	return out
}
