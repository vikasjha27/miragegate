// Command server is the MirageGate core engine: passive log ingestion,
// cross-IP actor correlation, 0–100 behavioral scoring, pluggable reactor
// actions, and the embedded HTMX dashboard.
//
// Per AGENTS.md: Go 1.23+, chi router, modernc.org/sqlite (WAL), zero CGO.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/api"
	"github.com/miragegate/miragegate/core-engine/internal/auth"
	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/forwarder"
	"github.com/miragegate/miragegate/core-engine/internal/ingestor"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/notifier"
	"github.com/miragegate/miragegate/core-engine/internal/pipeline"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/store"
	"github.com/miragegate/miragegate/core-engine/internal/web"
)

// Version is the core engine release (CEF product version in SIEM events).
const Version = "1.4.0"

type config struct {
	Port        string
	LogPaths    []string
	LogFormat   string
	FromStart   bool
	ExportDir   string
	Threshold   int
	WindowMin   int
	ReactorMode reactor.Mode
	WebhookURL  string
	WebhookSec  string
	CanaryToken string
	// HoneypotAuthStatus is the ForwardAuth divert status for honeypot
	// verdicts (v1.4.0): 200 (default) or 418.
	HoneypotAuthStatus int
}

func loadConfig() config {
	cfg := config{
		Port:        envStr("CORE_PORT", "8080"),
		LogFormat:   envStr("LOG_FORMAT", ingestor.FormatAuto),
		FromStart:   envBool("INGEST_FROM_START", true),
		ExportDir:   envStr("EXPORT_DIR", "exports"),
		Threshold:   envInt("DETECTION_THRESHOLD", 75),
		WindowMin:   envInt("WINDOW_MINUTES", 10),
		ReactorMode: reactor.Mode(envStr("REACTOR_MODE", "observe")),
		WebhookURL:  envStr("WEBHOOK_URL", ""),
		WebhookSec:  envStr("WEBHOOK_SECRET", ""),
		CanaryToken: envStr("CANARY_TOKEN", ""),
	}
	// ForwardAuth honeypot divert status (v1.4.0): 200 or 418 only.
	cfg.HoneypotAuthStatus = 200
	if s := envInt("FORWARD_AUTH_HONEYPOT_STATUS", 200); s == 418 {
		cfg.HoneypotAuthStatus = 418
	}
	// LOG_PATHS is a comma-separated list of dirs/files; LOG_DIR is the
	// conventional single directory (used by docker-compose).
	if paths := envStr("LOG_PATHS", ""); paths != "" {
		for _, p := range strings.Split(paths, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.LogPaths = append(cfg.LogPaths, p)
			}
		}
	}
	if len(cfg.LogPaths) == 0 {
		if dir := envStr("LOG_DIR", "logs"); dir != "" {
			cfg.LogPaths = []string{dir}
		}
	}
	return cfg
}

func main() {
	// distroless images have no shell, so the compose healthcheck invokes the
	// binary itself: `/server -healthcheck` probes localhost and exits 0/1.
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit")
	flag.Parse()

	cfg := loadConfig()
	logger := log.New(os.Stdout, "[miragegate] ", log.LstdFlags|log.LUTC)

	if *healthcheck {
		os.Exit(probeHealth(cfg.Port))
	}

	logger.Printf("core-engine v%s starting (port=%s threshold=%d reactor=%s store=%s)",
		Version, cfg.Port, cfg.Threshold, cfg.ReactorMode, envStr("STORE_DRIVER", "sqlite"))

	st, err := store.NewFromEnv()
	if err != nil {
		logger.Fatalf("store init: %v", err)
	}
	defer st.Close()

	// Built-in auth: bootstrap the admin user (ADMIN_USER / ADMIN_PASSWORD;
	// a random 16-char password is generated and logged ONCE when
	// ADMIN_PASSWORD is empty on a fresh database).
	authMgr := auth.NewManager(st, logger.Printf)
	if _, err := authMgr.Bootstrap(envStr("ADMIN_USER", "admin"), os.Getenv("ADMIN_PASSWORD")); err != nil {
		logger.Fatalf("auth bootstrap: %v", err)
	}

	// SIEM forwarder + alert notifier (v1.2.0): asynchronous, bounded and
	// non-blocking — they never slow detection. Configuration comes from the
	// settings panel (persisted) and is restored below.
	fwd, err := forwarder.New(forwarder.Config{}, logger.Printf)
	if err != nil {
		logger.Fatalf("forwarder: %v", err)
	}
	fwd.Start()

	ntf := notifier.New(notifier.Config{}, logger.Printf)
	ntf.Start()

	// Reactor first: the correlator fires detections into it.
	engine := reactor.NewEngine(cfg.ReactorMode, st,
		filepath.Join(cfg.ExportDir, "miragegate_actors.map"),
		cfg.WebhookURL, cfg.WebhookSec, logger.Printf)
	// v1.4.0: prime the in-memory ForwardAuth enforcement snapshot from the
	// persisted actor set so proxy subrequests are enforced from the first
	// request after a restart (no wait for the next detection).
	engine.PrimeEnforcement()

	// Honeypot routing → SIEM event (detections, policy re-evaluations and
	// manual overrides all flow through the reactor's status listener).
	// Suppressed drill traffic stays internal (no SIEM, no notifications).
	engine.SetStatusListener(func(d model.Detection, status string) {
		if d.Suppressed || status != model.StatusHoneypot {
			return
		}
		fwd.Emit(forwarder.Event{
			Timestamp: time.Now().UTC(), Kind: "honeypot_route",
			ActorKey: d.ActorKey, Score: d.Score, Status: status, IPs: d.IPs,
			Detail: "actor routed to miragegate-honeypot decoy surface",
		})
	})

	// Cloudflare edge pusher: env defaults; persisted settings override.
	if t := os.Getenv("CF_API_TOKEN"); t != "" {
		engine.SetCloudflare(t, os.Getenv("CF_ACCOUNT_ID"), os.Getenv("CF_LIST_ID"))
	}

	// Detection fanout: reactor → SIEM forwarder → alert notifier, with
	// red-team suppression gating (v1.3.0): suppressed drill detections keep
	// full internal recording but never reach external integrations.
	pipe := pipeline.New(engine, fwd, ntf)

	corr := correlator.New(st,
		correlator.WithThreshold(cfg.Threshold),
		correlator.WithWindow(time.Duration(cfg.WindowMin)*time.Minute),
		correlator.WithExporter(&correlator.BundleExporter{Dir: cfg.ExportDir, Store: st}),
		correlator.WithOnDetection(pipe.Handle),
		correlator.WithLogger(logger.Printf),
	)

	// Re-apply settings persisted via the /settings panel so operator
	// changes survive restarts (env values remain the first-boot defaults).
	restoreSettings(st, corr, engine, fwd, ntf, logger)

	// Ingestion: passive, non-blocking. One shared event channel; tailers drop
	// (with counters) under backpressure instead of stalling log producers.
	events := make(chan model.RequestEvent, 8192)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The dispatcher drains `events` until quit is closed. The channel itself
	// is never closed: tailers may still be mid-poll when shutdown starts,
	// and sending on a closed channel would panic. Stragglers simply land in
	// the buffered channel and are garbage-collected.
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case ev, ok := <-events:
				if !ok {
					return
				}
				corr.Ingest(ev)
			case <-quit:
				return
			}
		}
	}()

	watcher := ingestor.NewDirWatcher(cfg.LogPaths, cfg.LogFormat, events, cfg.FromStart, logger.Printf)
	go watcher.Run(ctx)

	srv := &api.Server{
		Corr:               corr,
		Store:              st,
		Engine:             engine,
		Auth:               authMgr,
		Forwarder:          fwd,
		Notifier:           ntf,
		ExportDir:          cfg.ExportDir,
		CanaryToken:        cfg.CanaryToken,
		WebFS:              web.FS(),
		HoneypotAuthStatus: cfg.HoneypotAuthStatus,
	}
	httpServer := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Printf("listening on :%s (dashboard: http://localhost:%s)", cfg.Port, cfg.Port)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("http server: %v", err)
		}
	}()

	<-ctx.Done()
	logger.Println("shutdown signal received, draining…")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)

	close(quit) // stop the dispatcher (tailers already exited with ctx)
	<-done
	corr.Wait() // drain deferred honeypot-telemetry attaches (≤ honeypotLinkRetry)
	fwd.Stop()  // drain the SIEM queue (bounded 5s)
	ntf.Stop()  // drain the notification queue (bounded 5s)
	logger.Println("bye")
}

// probeHealth performs the self-healthcheck used by container healthchecks.
func probeHealth(port string) int {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%s/healthz", port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck failed:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: unexpected status", resp.StatusCode)
		return 1
	}
	return 0
}

// restoreSettings applies persisted configuration (written by the settings
// panel) over the environment defaults.
func restoreSettings(st store.StateStore, corr *correlator.Correlator, engine *reactor.Engine,
	fwd *forwarder.Forwarder, ntf *notifier.Notifier, logger *log.Logger) {
	if v, ok := st.GetSetting("detection_threshold"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			corr.SetThreshold(n)
			logger.Printf("settings restored: detection_threshold=%d", n)
		}
	}
	if v, ok := st.GetSetting("reactor_mode"); ok {
		mode := reactor.ParseMode(v)
		engine.SetMode(mode)
		logger.Printf("settings restored: reactor_mode=%s", mode)
	}
	webhookURL, urlOK := st.GetSetting("webhook_url")
	webhookSecret, secOK := st.GetSetting("webhook_secret")
	if urlOK || secOK {
		engine.SetWebhook(webhookURL, webhookSecret)
		logger.Printf("settings restored: webhook %s",
			map[bool]string{true: "configured", false: "disabled"}[webhookURL != ""])
	}
	if v, ok := st.GetSetting("allowlist_cidrs"); ok {
		if err := corr.SetAllowlist(strings.Split(v, ",")); err != nil {
			logger.Printf("settings restored: allowlist ignored (%v)", err)
		} else {
			logger.Printf("settings restored: allowlist_cidrs=%s", v)
		}
	}
	cfToken, _ := st.GetSetting("cf_api_token")
	cfAccount, _ := st.GetSetting("cf_account_id")
	cfList, _ := st.GetSetting("cf_list_id")
	if cfToken != "" || cfAccount != "" || cfList != "" {
		engine.SetCloudflare(cfToken, cfAccount, cfList)
		logger.Printf("settings restored: cloudflare edge push %s",
			map[bool]string{true: "configured", false: "disabled"}[cfToken != "" && cfAccount != "" && cfList != ""])
	}

	// ── v1.2.0 detection tuning ────────────────────────────────────────
	t := corr.ScorerTuning()
	tuningChanged := false
	for _, tuning := range []struct {
		key string
		set func(int)
	}{
		{"weight_cadence", func(n int) { t.CadencePoints = n; tuningChanged = true }},
		{"weight_mutation", func(n int) { t.MutationPoints = n; tuningChanged = true }},
		{"weight_velocity", func(n int) { t.VelocityPoints = n; tuningChanged = true }},
		{"weight_recon", func(n int) { t.ReconPoints = n; tuningChanged = true }},
		{"llm_cadence_min_sec", func(n int) { t.CadenceMinGap = time.Duration(n) * time.Second; tuningChanged = true }},
		{"llm_cadence_max_sec", func(n int) { t.CadenceMaxGap = time.Duration(n) * time.Second; tuningChanged = true }},
		{"proxy_hop_count", func(n int) { t.VelocityMinIPs = n; tuningChanged = true }},
	} {
		if v, ok := st.GetSetting(tuning.key); ok {
			if n, err := strconv.Atoi(v); err == nil {
				tuning.set(n)
			}
		}
	}
	if tuningChanged {
		if err := corr.SetTuning(t); err != nil {
			logger.Printf("settings restored: tuning ignored (%v)", err)
		} else {
			logger.Printf("settings restored: detection tuning weights=%d/%d/%d/%d cadence=%d-%ds hop>=%d",
				t.CadencePoints, t.MutationPoints, t.VelocityPoints, t.ReconPoints,
				int(t.CadenceMinGap.Seconds()), int(t.CadenceMaxGap.Seconds()), t.VelocityMinIPs)
		}
	}
	if v, ok := st.GetSetting("window_minutes"); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			corr.SetWindow(time.Duration(n) * time.Minute)
			logger.Printf("settings restored: window_minutes=%d", n)
		}
	}

	// ── v1.2.0 SIEM forwarder ──────────────────────────────────────────
	var scfg forwarder.Config
	siemSeen := false
	if v, ok := st.GetSetting("siem_cef_enabled"); ok {
		scfg.CEFEnabled = parseBool(v)
		siemSeen = true
	}
	if v, ok := st.GetSetting("siem_cef_addr"); ok {
		scfg.CEFAddr = v
		siemSeen = true
	}
	if v, ok := st.GetSetting("siem_http_enabled"); ok {
		scfg.HTTPEnabled = parseBool(v)
		siemSeen = true
	}
	if v, ok := st.GetSetting("siem_http_url"); ok {
		scfg.HTTPURL = v
		siemSeen = true
	}
	if v, ok := st.GetSetting("siem_http_auth"); ok {
		scfg.HTTPAuth = v
		siemSeen = true
	}
	if v, ok := st.GetSetting("siem_http_skip_verify"); ok {
		scfg.HTTPSkipTLS = parseBool(v)
		siemSeen = true
	}
	if siemSeen {
		fwd.SetConfig(scfg)
		logger.Printf("settings restored: SIEM forwarder cef=%v(%s) http=%v(%s)",
			scfg.CEFEnabled, scfg.CEFAddr, scfg.HTTPEnabled, maskEndpoint(scfg.HTTPURL))
	}

	// ── v1.2.0 alert notifications (defaults: 15min cooldown, both triggers on) ──
	ncfg := notifier.Config{CooldownMinutes: 15, NotifyOnConfirmed: true, NotifyOnCanary: true}
	notifySeen := false
	for _, entry := range []struct {
		key string
		set func(string)
	}{
		{"notify_slack_url", func(v string) { ncfg.SlackURL = v; notifySeen = true }},
		{"notify_discord_url", func(v string) { ncfg.DiscordURL = v; notifySeen = true }},
		{"notify_teams_url", func(v string) { ncfg.TeamsURL = v; notifySeen = true }},
		{"notify_generic_url", func(v string) { ncfg.GenericURL = v; notifySeen = true }},
		{"notify_generic_secret", func(v string) { ncfg.GenericSecret = v; notifySeen = true }},
	} {
		if v, ok := st.GetSetting(entry.key); ok {
			entry.set(v)
		}
	}
	if v, ok := st.GetSetting("notification_cooldown_min"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			ncfg.CooldownMinutes = n
			notifySeen = true
		}
	}
	if v, ok := st.GetSetting("notify_on_confirmed"); ok {
		ncfg.NotifyOnConfirmed = parseBool(v)
		notifySeen = true
	}
	if v, ok := st.GetSetting("notify_on_canary"); ok {
		ncfg.NotifyOnCanary = parseBool(v)
		notifySeen = true
	}
	if notifySeen {
		ntf.SetConfig(ncfg)
		logger.Printf("settings restored: notifier cooldown=%dmin confirmed=%v canary=%v",
			ncfg.CooldownMinutes, ncfg.NotifyOnConfirmed, ncfg.NotifyOnCanary)
	}

	// ── v1.3.0 red-team suppression rules (persisted, time-bound) ──────
	if rules, err := st.ListSuppressionRules(); err == nil && len(rules) > 0 {
		corr.SetSuppressionRules(rules)
		active := 0
		for _, r := range rules {
			if r.SuppressionActive(time.Now().UTC()) {
				active++
			}
		}
		logger.Printf("settings restored: %d red-team suppression rule(s) loaded (%d active)",
			len(rules), active)
	}
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

func maskEndpoint(url string) string {
	if url == "" {
		return "unset"
	}
	if len(url) > 24 {
		return url[:24] + "…"
	}
	return url
}

func envStr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}
