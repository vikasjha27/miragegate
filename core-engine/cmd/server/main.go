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
	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/ingestor"
	"github.com/miragegate/miragegate/core-engine/internal/model"
	"github.com/miragegate/miragegate/core-engine/internal/reactor"
	"github.com/miragegate/miragegate/core-engine/internal/store"
	"github.com/miragegate/miragegate/core-engine/internal/web"
)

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

	logger.Printf("core-engine starting (port=%s threshold=%d reactor=%s store=%s)",
		cfg.Port, cfg.Threshold, cfg.ReactorMode, envStr("STORE_DRIVER", "sqlite"))

	st, err := store.NewFromEnv()
	if err != nil {
		logger.Fatalf("store init: %v", err)
	}
	defer st.Close()

	// Reactor first: the correlator fires detections into it.
	engine := reactor.NewEngine(cfg.ReactorMode, st,
		filepath.Join(cfg.ExportDir, "miragegate_actors.map"),
		cfg.WebhookURL, cfg.WebhookSec, logger.Printf)

	corr := correlator.New(st,
		correlator.WithThreshold(cfg.Threshold),
		correlator.WithWindow(time.Duration(cfg.WindowMin)*time.Minute),
		correlator.WithExporter(&correlator.BundleExporter{Dir: cfg.ExportDir, Store: st}),
		correlator.WithOnDetection(engine.Handle),
		correlator.WithLogger(logger.Printf),
	)

	// Re-apply settings persisted via the /settings panel so operator
	// changes survive restarts (env values remain the first-boot defaults).
	restoreSettings(st, corr, engine, logger)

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
		Corr:        corr,
		Store:       st,
		Engine:      engine,
		ExportDir:   cfg.ExportDir,
		CanaryToken: cfg.CanaryToken,
		WebFS:       web.FS(),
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
func restoreSettings(st store.StateStore, corr *correlator.Correlator, engine *reactor.Engine, logger *log.Logger) {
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
