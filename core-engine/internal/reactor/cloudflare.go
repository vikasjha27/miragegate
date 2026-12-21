package reactor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// defaultCloudflareBaseURL is the Cloudflare API v4 root.
const defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"

// CloudflarePusher pushes flagged IPs directly into a Cloudflare IP List so
// the edge blocks or reroutes confirmed-bad sources before they ever reach an
// origin. It complements the local Nginx/Caddy actor map: the map enforces at
// your own edge, the Cloudflare list enforces upstream of it.
//
// API used: POST /client/v4/accounts/{account_id}/ip_lists/{list_id}/items
type CloudflarePusher struct {
	Token     string
	AccountID string
	ListID    string
	BaseURL   string // overridable for tests
	Client    *http.Client
}

// NewCloudflarePusher builds a pusher; all three credentials are required for
// it to be enabled.
func NewCloudflarePusher(token, accountID, listID string) *CloudflarePusher {
	return &CloudflarePusher{
		Token:     token,
		AccountID: accountID,
		ListID:    listID,
		BaseURL:   defaultCloudflareBaseURL,
		Client:    &http.Client{Timeout: 15 * time.Second},
	}
}

// Enabled reports whether all credentials are configured.
func (p *CloudflarePusher) Enabled() bool {
	return p != nil && p.Token != "" && p.AccountID != "" && p.ListID != ""
}

func (p *CloudflarePusher) itemsURL() string {
	return fmt.Sprintf("%s/accounts/%s/ip_lists/%s/items",
		p.BaseURL, p.AccountID, p.ListID)
}

// PushIP adds (or updates) a single IP in the Cloudflare IP list. A comment
// attributing the MirageGate actor is attached for SOC context.
func (p *CloudflarePusher) PushIP(ctx context.Context, ip, comment string) error {
	if !p.Enabled() {
		return fmt.Errorf("cloudflare: pusher not configured")
	}
	body, err := json.Marshal(map[string]string{"ip": ip, "comment": comment})
	if err != nil {
		return fmt.Errorf("cloudflare: marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.itemsURL(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("cloudflare: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.Token)

	resp, err := p.Client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: send: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("cloudflare: push %s: http %d: %s", ip, resp.StatusCode, cloudflareError(respBody))
}

// PushIPs pushes every IP, attempting all of them and returning the per-IP
// errors (nil entries = success).
func (p *CloudflarePusher) PushIPs(ctx context.Context, ips []string, comment string) []error {
	errs := make([]error, 0, len(ips))
	for _, ip := range ips {
		if err := p.PushIP(ctx, ip, comment); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// cloudflareError extracts the message from a Cloudflare error envelope.
func cloudflareError(body []byte) string {
	var envelope struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil && len(envelope.Errors) > 0 {
		return envelope.Errors[0].Message
	}
	if len(body) == 0 {
		return "(empty response)"
	}
	return string(body)
}
