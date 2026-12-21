package reactor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// Webhook dispatches signed JSON detection payloads.
//
// Signature scheme:
//
//	X-MirageGate-Signature: sha256=HMAC_SHA256(secret, "<unix_ts>" + "." + body)
//	X-MirageGate-Timestamp: <unix_ts>
type Webhook struct {
	URL    string
	Secret string
	Client *http.Client
}

// NewWebhook builds a webhook dispatcher; empty URL disables it.
func NewWebhook(url, secret string) *Webhook {
	return &Webhook{
		URL:    url,
		Secret: secret,
		Client: &http.Client{Timeout: 10 * time.Second},
	}
}

// Enabled reports whether a URL is configured.
func (w *Webhook) Enabled() bool { return w != nil && w.URL != "" }

// Payload is the JSON body delivered to webhook consumers.
type Payload struct {
	Event        string              `json:"event"`
	ActorKey     string              `json:"actor_key"`
	Score        int                 `json:"score"`
	Status       string              `json:"status"`
	Confirmed    bool                `json:"confirmed"`
	IPs          []string            `json:"ips"`
	Factors      []model.ScoreFactor `json:"factors"`
	BundleID     string              `json:"bundle_id,omitempty"`
	BundleSHA256 string              `json:"bundle_sha256,omitempty"`
	Timestamp    time.Time           `json:"timestamp"`
}

// Sign computes the hex HMAC-SHA256 over "<ts>.<body>" with the shared secret.
func Sign(secret string, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Dispatch sends one signed detection payload.
func (w *Webhook) Dispatch(ctx context.Context, d model.Detection) error {
	if !w.Enabled() {
		return nil
	}
	payload := Payload{
		Event:        "detection.confirmed",
		ActorKey:     d.ActorKey,
		Score:        d.Score,
		Status:       d.Status,
		Confirmed:    d.Confirmed,
		IPs:          d.IPs,
		Factors:      d.Factors,
		BundleID:     d.BundleID,
		BundleSHA256: d.BundleSHA,
		Timestamp:    d.Timestamp,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("webhook: marshal: %w", err)
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MirageGate-Core/1.0")
	req.Header.Set("X-MirageGate-Timestamp", ts)
	req.Header.Set("X-MirageGate-Signature", "sha256="+Sign(w.Secret, ts, body))

	resp, err := w.Client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: send: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: unexpected status %d", resp.StatusCode)
	}
	return nil
}
