package forwarder

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxUDPMessage caps a single syslog datagram to stay MTU-safe.
const maxUDPMessage = 1400

// ── Syslog sink (CEF over TCP/UDP) ───────────────────────────────────────

// SyslogSink sends framed syslog lines over TCP or UDP. TCP connections are
// persistent with lazy redial; UDP uses a persistent datagram socket.
type SyslogSink struct {
	network      string // "tcp" | "udp"
	addr         string
	mu           sync.Mutex
	conn         net.Conn
	closed       bool
	writeTimeout time.Duration
	logf         func(format string, args ...any)
}

// NewSyslogSink parses "tcp://host:port" / "udp://host:port" (bare host:port
// defaults to TCP) and builds the sink without dialing (lazy connect).
func NewSyslogSink(addr string, logf func(string, ...any)) (*SyslogSink, error) {
	network, hostport, err := parseSyslogAddr(addr)
	if err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &SyslogSink{
		network:      network,
		addr:         hostport,
		writeTimeout: 5 * time.Second,
		logf:         logf,
	}, nil
}

func parseSyslogAddr(addr string) (network, hostport string, err error) {
	switch {
	case strings.HasPrefix(addr, "tcp://"):
		network, hostport = "tcp", strings.TrimPrefix(addr, "tcp://")
	case strings.HasPrefix(addr, "udp://"):
		network, hostport = "udp", strings.TrimPrefix(addr, "udp://")
	case strings.Contains(addr, "://"):
		return "", "", fmt.Errorf("forwarder: unsupported syslog scheme in %q (want tcp:// or udp://)", addr)
	default:
		network, hostport = "tcp", addr
	}
	if hostport == "" {
		return "", "", errors.New("forwarder: empty syslog address")
	}
	return network, hostport, nil
}

// Send writes one framed line. TCP appends the newline framing required by
// RFC 6587-style line-delimited syslog; UDP datagrams are capped at 1400
// bytes. On TCP write failure the connection is dropped and redialed on the
// next Send.
func (s *SyslogSink) Send(_ context.Context, line string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("forwarder: syslog sink closed")
	}

	msg := line
	if s.network == "tcp" {
		msg += "\n"
	} else if len(msg) > maxUDPMessage {
		s.logf("forwarder: truncating CEF message to %d bytes for UDP", maxUDPMessage)
		msg = msg[:maxUDPMessage]
	}

	if s.conn == nil {
		conn, err := net.DialTimeout(s.network, s.addr, 5*time.Second)
		if err != nil {
			return fmt.Errorf("forwarder: syslog dial %s %s: %w", s.network, s.addr, err)
		}
		s.conn = conn
	}

	deadline := time.Now().Add(s.writeTimeout)
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("forwarder: syslog deadline: %w", err)
	}
	if _, err := s.conn.Write([]byte(msg)); err != nil {
		_ = s.conn.Close()
		s.conn = nil // redial on next send
		return fmt.Errorf("forwarder: syslog write %s: %w", s.addr, err)
	}
	return nil
}

// Close marks the sink closed and releases the connection.
func (s *SyslogSink) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

// ── HTTP/HTTPS sink (JSON over webhook / HEC) ────────────────────────────

// HTTPSink POSTs JSON events to a configured URL. Compatible with Splunk HEC
// (Authorization: Splunk <token>), Elastic (Authorization: ApiKey <b64>) and
// generic webhooks; TLS verification can be disabled for lab appliances.
type HTTPSink struct {
	url        string
	authHeader string
	client     *http.Client
}

// NewHTTPSink builds the sink. authHeader is the FULL Authorization header
// value (e.g. "Splunk abc123" or "Bearer xyz"). skipVerify disables TLS
// certificate verification (lab/self-signed only).
func NewHTTPSink(url, auth string, skipVerify bool) *HTTPSink {
	transport := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if skipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 — explicit operator toggle for lab appliances
	}
	return &HTTPSink{
		url:        url,
		authHeader: auth,
		client:     &http.Client{Timeout: 10 * time.Second, Transport: transport},
	}
}

// Send posts the payload and returns the HTTP status. Non-2xx is an error.
func (h *HTTPSink) Send(ctx context.Context, payload []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MirageGate-Forwarder/1.4.0")
	if h.authHeader != "" {
		req.Header.Set("Authorization", h.authHeader)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("forwarder: siem http %s returned %d", h.url, resp.StatusCode)
	}
	return resp.StatusCode, nil
}
