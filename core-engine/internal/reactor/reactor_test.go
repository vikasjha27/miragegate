package reactor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/store"
)

func newMemStore(t *testing.T) store.StateStore {
	t.Helper()
	st, err := store.NewSQLite(":memory:", 10*time.Minute)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestMapWriterNginxFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "miragegate_actors.map")
	w := NewMapWriter(path)

	actors := []model.Actor{
		{Key: strings.Repeat("a", 64), Status: model.StatusBlocked, Score: 90, IPs: []string{"1.1.1.1", "2.2.2.2"}},
		{Key: strings.Repeat("b", 64), Status: model.StatusHoneypot, Score: 100, IPs: []string{"3.3.3.3"}},
		{Key: strings.Repeat("c", 64), Status: model.StatusObserved, Score: 30}, // unconfirmed observe: covered by default
		{Key: strings.Repeat("d", 64), Status: model.StatusObserved, Score: 80, Confirmed: true},
	}
	if err := w.Write(actors); err != nil {
		t.Fatalf("Write: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)

	for _, want := range []string{
		"map $remote_addr $mg_action {",                   // IP-keyed enforcement map
		"map $http_x_miragegate_actor $mg_actor_action {", // ActorKey propagation map
		`default "observe";`,
		`"` + strings.Repeat("a", 64) + `" "block"`,
		`"` + strings.Repeat("b", 64) + `" "honeypot"`,
		`"` + strings.Repeat("d", 64) + `" "observe"`, // confirmed actors get an explicit entry
		`"1.1.1.1" "block"`,                           // IP map entry for the blocked actor
		`"2.2.2.2" "block"`,
		`"3.3.3.3" "honeypot"`,
	} {
		if !strings.Contains(content, want) {
			t.Errorf("map missing %q\n--- content ---\n%s", want, content)
		}
	}
	// Unconfirmed observe-only actor must NOT be listed (default covers it).
	if strings.Contains(content, strings.Repeat("c", 64)) {
		t.Error("unconfirmed observed actor should rely on the map default")
	}
	// Atomic write leaves no temp file behind.
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("temp file left behind after atomic write")
	}
	// Exactly one closing brace at the end.
	if !strings.HasSuffix(strings.TrimRight(content, "\n"), "}") {
		t.Error("map not properly terminated")
	}
}

func TestWebhookSignatureAndDelivery(t *testing.T) {
	const secret = "s3cr3t"

	var (
		gotSig  string
		gotTS   string
		gotBody []byte
		gotCT   string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-MirageGate-Signature")
		gotTS = r.Header.Get("X-MirageGate-Timestamp")
		gotCT = r.Header.Get("Content-Type")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wh := NewWebhook(srv.URL, secret)
	if !wh.Enabled() {
		t.Fatal("webhook with URL should be enabled")
	}

	det := model.Detection{
		ActorKey:  "actor-key-1",
		Score:     90,
		Status:    model.StatusBlocked,
		IPs:       []string{"203.0.113.10"},
		BundleID:  "bundle-1",
		BundleSHA: "abc123",
		Confirmed: true,
		Timestamp: time.Now().UTC(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := wh.Dispatch(ctx, det); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	if gotCT != "application/json" {
		t.Errorf("content-type = %q", gotCT)
	}
	// Verify the HMAC independently.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(gotTS))
	mac.Write([]byte("."))
	mac.Write(gotBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != want {
		t.Errorf("signature mismatch:\n got %s\nwant %s", gotSig, want)
	}
	// Sign() helper must agree.
	if "sha256="+Sign(secret, gotTS, gotBody) != gotSig {
		t.Error("Sign() helper disagrees with request signature")
	}

	var payload Payload
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("payload not JSON: %v", err)
	}
	if payload.Event != "detection.confirmed" || payload.ActorKey != "actor-key-1" || payload.Score != 90 {
		t.Errorf("payload mismatch: %+v", payload)
	}
}

func TestWebhookDisabledWithoutURL(t *testing.T) {
	wh := NewWebhook("", "secret")
	if wh.Enabled() {
		t.Error("empty URL must disable webhook")
	}
	if err := wh.Dispatch(context.Background(), model.Detection{}); err != nil {
		t.Errorf("disabled webhook should no-op, got %v", err)
	}
}

func TestEngineUpdatesStatusAndRewritesMap(t *testing.T) {
	st := newMemStore(t)
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "miragegate_actors.map")

	if err := st.UpsertActor(&model.Actor{
		Key: "actor-1", FirstSeen: time.Now(), LastSeen: time.Now(),
		Score: 90, Status: model.StatusObserved,
	}); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(ModeBlock, st, mapPath, "", "", nil)
	eng.Handle(model.Detection{ActorKey: "actor-1", Score: 90, Timestamp: time.Now().UTC()})

	a, ok := st.GetActor("actor-1")
	if !ok || a.Status != model.StatusBlocked {
		t.Fatalf("actor status after block mode: ok=%v actor=%+v", ok, a)
	}
	data, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatalf("map not written: %v", err)
	}
	if !strings.Contains(string(data), `"block"`) {
		t.Errorf("map does not reflect blocked actor:\n%s", data)
	}
	if eng.Mode() != ModeBlock {
		t.Errorf("mode = %v", eng.Mode())
	}
}

func TestSetWebhookRoundTrip(t *testing.T) {
	st := newMemStore(t)
	eng := NewEngine(ModeObserve, st, filepath.Join(t.TempDir(), "map"), "", "", nil)

	if u, s := eng.WebhookConfig(); u != "" || s != "" {
		t.Errorf("fresh engine webhook = %q/%q, want empty", u, s)
	}
	eng.SetWebhook("https://soc.example.test/hook", "sec")
	u, s := eng.WebhookConfig()
	if u != "https://soc.example.test/hook" || s != "sec" {
		t.Errorf("webhook config = %q/%q", u, s)
	}
	eng.SetWebhook("", "sec") // empty URL disables
	if eng.Webhook().Enabled() {
		t.Error("empty URL should disable webhook")
	}
}

func TestApplyManualAction(t *testing.T) {
	st := newMemStore(t)
	mapPath := filepath.Join(t.TempDir(), "miragegate_actors.map")
	eng := NewEngine(ModeObserve, st, mapPath, "", "", nil)

	if err := st.UpsertActor(&model.Actor{
		Key: "k1", FirstSeen: time.Now(), LastSeen: time.Now(),
		Score: 90, Status: model.StatusObserved,
	}); err != nil {
		t.Fatal(err)
	}

	status, err := eng.ApplyManualAction("k1", "block")
	if err != nil || status != model.StatusBlocked {
		t.Fatalf("block: status=%q err=%v", status, err)
	}
	a, _ := st.GetActor("k1")
	if a.Status != model.StatusBlocked {
		t.Errorf("stored status = %q", a.Status)
	}
	data, err := os.ReadFile(mapPath)
	if err != nil || !strings.Contains(string(data), `"block"`) {
		t.Errorf("map not regenerated with block entry: %v %s", err, data)
	}

	status, err = eng.ApplyManualAction("k1", "honeypot")
	if err != nil || status != model.StatusHoneypot {
		t.Fatalf("honeypot: status=%q err=%v", status, err)
	}

	status, err = eng.ApplyManualAction("k1", "clear")
	if err != nil || status != model.StatusObserved {
		t.Fatalf("clear: status=%q err=%v", status, err)
	}

	if _, err := eng.ApplyManualAction("k1", "vaporize"); err == nil {
		t.Error("unknown action should error")
	}
}

func TestApplyPolicyModeToggleRegeneratesMap(t *testing.T) {
	st := newMemStore(t)
	mapPath := filepath.Join(t.TempDir(), "miragegate_actors.map")
	eng := NewEngine(ModeObserve, st, mapPath, "", "", nil)

	// A canary-confirmed actor (always detected) and a quiet below-threshold actor.
	if err := st.UpsertActor(&model.Actor{
		Key: "k-confirmed", FirstSeen: time.Now(), LastSeen: time.Now(),
		Score: 100, Status: model.StatusObserved, Confirmed: true,
		IPs: []string{"203.0.113.10"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertActor(&model.Actor{
		Key: "k-quiet", FirstSeen: time.Now(), LastSeen: time.Now(),
		Score: 10, Status: model.StatusObserved,
	}); err != nil {
		t.Fatal(err)
	}

	var synced []string
	sync := func(key, status string) { synced = append(synced, key+":"+status) }

	// observe: confirmed actor keeps observed status but gets an explicit map
	// entry; map is regenerated immediately.
	if _, err := eng.ApplyPolicy(75, sync); err != nil {
		t.Fatalf("ApplyPolicy(observe): %v", err)
	}
	data, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"k-confirmed" "observe"`) {
		t.Errorf("observe-mode map missing confirmed entry:\n%s", data)
	}
	if len(synced) != 0 {
		t.Errorf("unexpected sync calls in observe mode: %v", synced)
	}

	// Toggle to honeypot: immediate re-evaluation of the confirmed actor.
	eng.SetMode(ModeHoneypot)
	updated, err := eng.ApplyPolicy(75, sync)
	if err != nil {
		t.Fatalf("ApplyPolicy(honeypot): %v", err)
	}
	if updated != 1 {
		t.Errorf("updated = %d, want 1 (only the confirmed actor)", updated)
	}
	if len(synced) != 1 || synced[0] != "k-confirmed:"+model.StatusHoneypot {
		t.Errorf("sync calls = %v, want [k-confirmed:honeypotted]", synced)
	}

	a, _ := st.GetActor("k-confirmed")
	if a.Status != model.StatusHoneypot {
		t.Errorf("stored status = %q, want honeypotted", a.Status)
	}
	quiet, _ := st.GetActor("k-quiet")
	if quiet.Status != model.StatusObserved {
		t.Errorf("quiet actor was touched: %q", quiet.Status)
	}

	data, _ = os.ReadFile(mapPath)
	content := string(data)
	if !strings.Contains(content, `"k-confirmed" "honeypot"`) {
		t.Errorf("ActorKey map missing honeypot entry:\n%s", content)
	}
	if !strings.Contains(content, `"203.0.113.10" "honeypot"`) {
		t.Errorf("IP enforcement map missing honeypot entry:\n%s", content)
	}
	if strings.Contains(content, `"k-quiet"`) {
		t.Error("quiet actor should rely on the map default")
	}

	// Toggle to block: detected actor becomes blocked; map follows.
	eng.SetMode(ModeBlock)
	if _, err := eng.ApplyPolicy(75, nil); err != nil {
		t.Fatalf("ApplyPolicy(block): %v", err)
	}
	data, _ = os.ReadFile(mapPath)
	if !strings.Contains(string(data), `"k-confirmed" "block"`) {
		t.Errorf("block-mode map missing entry:\n%s", data)
	}

	// Threshold above the actor's score does NOT un-detect a confirmed actor
	// (confirmation bypasses the threshold), but a high-score unconfirmed actor
	// above the old threshold falls out when the threshold rises.
	if err := st.UpsertActor(&model.Actor{
		Key: "k-hot", FirstSeen: time.Now(), LastSeen: time.Now(),
		Score: 80, Status: model.StatusBlocked,
	}); err != nil {
		t.Fatal(err)
	}
	eng.SetMode(ModeObserve)
	if _, err := eng.ApplyPolicy(90, nil); err != nil {
		t.Fatalf("ApplyPolicy(threshold 90): %v", err)
	}
	// k-hot (80 < 90, unconfirmed) keeps its manual blocked status.
	hot, _ := st.GetActor("k-hot")
	if hot.Status != model.StatusBlocked {
		t.Errorf("manual override on quiet actor was reverted: %q", hot.Status)
	}
	// k-confirmed remains detected (confirmation bypasses threshold).
	c2, _ := st.GetActor("k-confirmed")
	if c2.Status != model.StatusObserved {
		t.Errorf("confirmed actor status = %q, want observed (observe mode)", c2.Status)
	}
}

func TestParseMode(t *testing.T) {
	cases := map[string]Mode{
		"block":    ModeBlock,
		"honeypot": ModeHoneypot,
		"observe":  ModeObserve,
		"nonsense": ModeObserve,
		"":         ModeObserve,
	}
	for in, want := range cases {
		if got := ParseMode(in); got != want {
			t.Errorf("ParseMode(%q) = %q, want %q", in, got, want)
		}
	}
}
