package correlator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── v1.3.0 Authorized Red-Team Alert Suppression ─────────────────────────

func suppRule(mode, cidrs, secret string, expires *time.Time) model.SuppressionRule {
	return model.SuppressionRule{
		ID:           model.NewID(),
		Label:        "Q1 Authorized Drill",
		Enabled:      true,
		Mode:         mode,
		CIDRList:     cidrs,
		HeaderSecret: secret,
		ExpiresAt:    expires,
		CreatedAt:    time.Now().UTC(),
	}
}

func timePtr(t time.Time) *time.Time { return &t }

// newSuppCorrelator builds a correlator wired for suppression tests: single
// recon event (/.env, +15) crosses a threshold of 15.
func newSuppCorrelator(t *testing.T) (*Correlator, *[]model.Detection, string) {
	t.Helper()
	st, dir := newTestStore(t)
	var detections []model.Detection
	corr := New(st,
		WithThreshold(15),
		WithExporter(&BundleExporter{Dir: filepath.Join(dir, "exports"), Store: st}),
		WithOnDetection(func(d model.Detection) { detections = append(detections, d) }),
	)
	return corr, &detections, dir
}

func TestSuppressionMuteAlertsRecordsEverythingButMutesAlerts(t *testing.T) {
	corr, detections, dir := newSuppCorrelator(t)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	corr.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionMuteAlerts, "203.0.113.0/24", "", timePtr(t0.Add(time.Hour))),
	})

	// artestIPs[0] = 203.0.113.10 — inside the drill CIDR.
	corr.Ingest(evt(0, t0, "GET", "/.env", "", ""))

	if len(*detections) != 1 {
		t.Fatalf("detections = %d, want 1 (mute_alerts keeps correlation)", len(*detections))
	}
	det := (*detections)[0]
	if !det.Suppressed || det.SuppressionLabel != "Q1 Authorized Drill" {
		t.Errorf("detection suppression provenance missing: %+v", det)
	}

	// The actor snapshot is latched + persisted with the label.
	sessions := corr.ListSessions()
	if len(sessions) != 1 || !sessions[0].Suppressed {
		t.Fatalf("session not marked suppressed: %+v", sessions)
	}

	// The forensic bundle was still written — evidence is never muted.
	entries, err := os.ReadDir(filepath.Join(dir, "exports"))
	if err != nil || len(entries) == 0 {
		t.Errorf("suppressed detection must still export a bundle: err=%v entries=%d", err, len(entries))
	}

	// The stored event carries the suppression provenance.
	st := sessions[0]
	if !st.Suppressed || st.SuppressionLabel != "Q1 Authorized Drill" {
		t.Errorf("actor snapshot missing suppression: %+v", st)
	}
}

func TestSuppressionExpiredWindowDoesNotMute(t *testing.T) {
	corr, detections, _ := newSuppCorrelator(t)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	// Rule expired BEFORE the event happened.
	corr.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionMuteAlerts, "203.0.113.0/24", "", timePtr(t0.Add(-time.Minute))),
	})
	corr.Ingest(evt(0, t0, "GET", "/.env", "", ""))

	if len(*detections) != 1 {
		t.Fatalf("detections = %d, want 1", len(*detections))
	}
	if (*detections)[0].Suppressed {
		t.Error("expired suppression rule must NOT mute the detection")
	}
	if corr.ListSessions()[0].Suppressed {
		t.Error("expired suppression rule must NOT latch the session")
	}
}

func TestSuppressionDisabledRuleDoesNotMute(t *testing.T) {
	corr, detections, _ := newSuppCorrelator(t)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	r := suppRule(model.SuppressionMuteAlerts, "203.0.113.0/24", "", nil)
	r.Enabled = false
	corr.SetSuppressionRules([]model.SuppressionRule{r})
	corr.Ingest(evt(0, t0, "GET", "/.env", "", ""))

	if len(*detections) != 1 || (*detections)[0].Suppressed {
		t.Errorf("disabled rule must not mute: detections=%+v", *detections)
	}
}

func TestSuppressionBypassAllSkipsCorrelationEntirely(t *testing.T) {
	corr, detections, dir := newSuppCorrelator(t)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	corr.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionBypassAll, "203.0.113.0/24", "", timePtr(t0.Add(time.Hour))),
	})
	corr.Ingest(evt(0, t0, "GET", "/.env", "", ""))

	if len(*detections) != 0 {
		t.Errorf("bypass_all must not fire detections: %d", len(*detections))
	}
	if len(corr.ListSessions()) != 0 {
		t.Error("bypass_all must not create a session")
	}
	if corr.SuppressionBypasses() != 1 {
		t.Errorf("bypass counter = %d, want 1", corr.SuppressionBypasses())
	}
	// Nothing exported, nothing persisted.
	if entries, _ := os.ReadDir(filepath.Join(dir, "exports")); len(entries) != 0 {
		t.Errorf("bypass_all must not export bundles, found %d", len(entries))
	}
}

func TestSuppressionHeaderSecretFollowsRotatingProxies(t *testing.T) {
	st, dir := newTestStore(t)
	var detections []model.Detection
	corr := New(st,
		WithThreshold(15),
		WithExporter(&BundleExporter{Dir: filepath.Join(dir, "exports"), Store: st}),
		WithOnDetection(func(d model.Detection) { detections = append(detections, d) }),
	)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	// Header-secret-only rule: follows the drill through ANY egress IP.
	corr.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionMuteAlerts, "", "drill-secret-2026", nil),
	})

	mkEvent := func(ip string, tagged bool) model.RequestEvent {
		headers := map[string]string{
			"host":       "api.target.example",
			"accept":     "*/*",
			"user-agent": artestUA,
		}
		order := []string{"host", "accept", "user-agent"}
		if tagged {
			headers[model.RedTeamHeader] = "drill-secret-2026"
			order = append(order, model.RedTeamHeader)
		}
		return model.RequestEvent{
			ID: model.NewID(), Timestamp: t0, Source: model.SourceNginx,
			SourceIP: ip, Method: "GET", Path: "/.env", StatusCode: 200,
			UserAgent: artestUA, Headers: headers, HeaderOrder: order, TLSHint: "h2",
		}
	}

	// Unrelated IP, no header → normal detection.
	corr.Ingest(mkEvent("198.51.100.50", false))
	if len(detections) != 1 || detections[0].Suppressed {
		t.Fatalf("untagged traffic must not be suppressed: %+v", detections)
	}

	// Drill IP outside any CIDR but tagged → suppressed detection.
	corr.Ingest(mkEvent("192.0.2.99", true))
	if len(detections) != 2 {
		t.Fatalf("detections = %d, want 2", len(detections))
	}
	if !detections[1].Suppressed || detections[1].SuppressionLabel != "Q1 Authorized Drill" {
		t.Errorf("tagged traffic not suppressed: %+v", detections[1])
	}

	// Wrong secret must NOT match (constant-time compare). A distinct header
	// order keeps it a fresh session so we can observe its own detection.
	bad := mkEvent("192.0.2.98", true)
	bad.Headers[model.RedTeamHeader] = "wrong-secret"
	bad.Headers["x-note"] = "1"
	bad.HeaderOrder = append(bad.HeaderOrder, "x-note")
	corr.Ingest(bad)
	if len(detections) != 3 {
		t.Fatalf("detections = %d, want 3", len(detections))
	}
	if detections[2].Suppressed {
		t.Error("wrong header secret must not match the rule")
	}
}

func TestSuppressionLatchSurvivesRuleRemoval(t *testing.T) {
	corr, _, _ := newSuppCorrelator(t)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	corr.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionMuteAlerts, "203.0.113.0/24", "", nil),
	})
	corr.Ingest(evt(0, t0, "GET", "/.env", "", ""))

	// Drill window ends mid-session.
	corr.SetSuppressionRules(nil)
	corr.Ingest(evt(1, t0.Add(time.Minute), "GET", "/swagger.json", "", ""))

	// The session stays latched: later traffic keeps the SUPPRESSED badge.
	sessions := corr.ListSessions()
	if len(sessions) != 1 || !sessions[0].Suppressed {
		t.Fatalf("suppression latch lost after rule removal: %+v", sessions)
	}
	if sessions[0].SuppressionLabel != "Q1 Authorized Drill" {
		t.Errorf("latch label lost: %+v", sessions[0])
	}
}

func TestConfirmCanaryHonorsSuppression(t *testing.T) {
	t0 := time.Now().UTC()

	// bypass_all → the drill explicitly excludes canary confirmation.
	corrA, detectionsA, _ := newSuppCorrelator(t)
	corrA.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionBypassAll, "203.0.113.77/32", "", timePtr(t0.Add(time.Hour))),
	})
	if det := corrA.ConfirmCanary("203.0.113.77", artestUA, "/.env", "leaked"); det != nil {
		t.Errorf("bypass_all canary confirmation must return nil, got %+v", det)
	}
	if len(*detectionsA) != 0 {
		t.Errorf("bypass_all canary fired a detection: %d", len(*detectionsA))
	}

	// mute_alerts → confirmation happens, but the detection is marked.
	corrB, detectionsB, _ := newSuppCorrelator(t)
	corrB.SetSuppressionRules([]model.SuppressionRule{
		suppRule(model.SuppressionMuteAlerts, "203.0.113.77/32", "", timePtr(t0.Add(time.Hour))),
	})
	det := corrB.ConfirmCanary("203.0.113.77", artestUA, "/.env", "leaked")
	if det == nil {
		t.Fatal("mute_alerts must keep canary confirmation")
	}
	if !det.Suppressed || !det.Confirmed || det.SuppressionLabel != "Q1 Authorized Drill" {
		t.Errorf("canary detection missing suppression provenance: %+v", det)
	}
	if len(*detectionsB) != 1 {
		t.Errorf("fanout should see exactly 1 detection, got %d", len(*detectionsB))
	}
}

// ── v1.3.0 stealth / redirector mismatch scoring ─────────────────────────

func TestStealthMismatchUnit(t *testing.T) {
	modernChrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	modernFirefox := "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
	oldChrome := "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/89.0.4389.82 Safari/537.36"

	cases := []struct {
		name    string
		e       model.RequestEvent
		wantHit bool
	}{
		{"modern chrome without fetch/lang headers", model.RequestEvent{
			UserAgent: modernChrome,
			Headers:   map[string]string{},
		}, true},
		{"modern chrome with both headers", model.RequestEvent{
			UserAgent: modernChrome,
			Headers:   map[string]string{"sec-fetch-mode": "navigate", "accept-language": "en-US"},
		}, false},
		{"modern chrome missing only accept-language", model.RequestEvent{
			UserAgent: modernChrome,
			Headers:   map[string]string{"sec-fetch-mode": "navigate"},
		}, true},
		{"modern firefox missing sec-fetch-mode", model.RequestEvent{
			UserAgent: modernFirefox,
			Headers:   map[string]string{"accept-language": "en-US"},
		}, true},
		{"old chrome never flagged", model.RequestEvent{
			UserAgent: oldChrome,
			Headers:   map[string]string{},
		}, false},
		{"non-browser UA never flagged", model.RequestEvent{
			UserAgent: "python-requests/2.31.0",
			Headers:   map[string]string{},
		}, false},
		{"redirector relay header flags regardless of UA", model.RequestEvent{
			UserAgent: "curl/8.4.0",
			Headers:   map[string]string{"x-redirector-target": "https://origin.example/x"},
		}, true},
	}
	for _, tc := range cases {
		_, got := stealthMismatch(tc.e)
		if got != tc.wantHit {
			t.Errorf("%s: hit=%v want %v", tc.name, got, tc.wantHit)
		}
	}
}

func TestStealthFactorAwardedAndWeighted(t *testing.T) {
	st, dir := newTestStore(t)
	var detections []model.Detection
	corr := New(st,
		WithThreshold(1000), // never fire; we only inspect awarded factors
		WithExporter(&BundleExporter{Dir: filepath.Join(dir, "exports"), Store: st}),
		WithOnDetection(func(d model.Detection) { detections = append(detections, d) }),
	)
	// Custom weight proves the factor is operator-tunable.
	tuning := DefaultTuning()
	tuning.StealthPoints = 42
	if err := corr.SetTuning(tuning); err != nil {
		t.Fatal(err)
	}

	base := time.Now().UTC()
	e := model.RequestEvent{
		ID: model.NewID(), Timestamp: base, Source: model.SourceNginx,
		SourceIP: "203.0.113.200", Method: "GET", Path: "/index.html", StatusCode: 200,
		UserAgent:   "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
		Headers:     map[string]string{"host": "t.example"},
		HeaderOrder: []string{"host"}, TLSHint: "h2",
	}
	corr.Ingest(e)

	sessions := corr.ListSessions()
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d", len(sessions))
	}
	var found *model.ScoreFactor
	for i := range sessions[0].Factors {
		if sessions[0].Factors[i].ID == FactorStealth {
			found = &sessions[0].Factors[i]
		}
	}
	if found == nil {
		t.Fatal("stealth_mismatch factor not awarded for header-less modern Chrome UA")
	}
	if found.Points != 42 {
		t.Errorf("stealth points = %d, want configured 42", found.Points)
	}
	if !strings.Contains(strings.ToLower(found.Detail), "sec-fetch-mode") {
		t.Errorf("factor detail should name the missing header: %q", found.Detail)
	}
}

func TestStealthTuningValidation(t *testing.T) {
	tuning := DefaultTuning()
	if tuning.StealthPoints != PointsStealth {
		t.Errorf("default stealth points = %d, want %d", tuning.StealthPoints, PointsStealth)
	}
	tuning.StealthPoints = 101
	if err := tuning.Validate(); err == nil {
		t.Error("weight_stealth=101 must fail validation")
	}
	tuning.StealthPoints = 0
	if err := tuning.Validate(); err != nil {
		t.Errorf("weight_stealth=0 must be valid (factor off): %v", err)
	}
}
