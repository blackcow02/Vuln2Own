// Command vuln2own is the single binary: it wires config, store, the Service
// implementation and the HTTP routes, and switches between the in-process
// Service and the remote HTTP client based on API_URL.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/blackcow02/vuln2own/internal/api"
	"github.com/blackcow02/vuln2own/internal/app"
	"github.com/blackcow02/vuln2own/internal/app/enrich"
	"github.com/blackcow02/vuln2own/internal/app/evidence"
	"github.com/blackcow02/vuln2own/internal/app/infer"
	"github.com/blackcow02/vuln2own/internal/app/news"
	"github.com/blackcow02/vuln2own/internal/app/scan"
	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/auth"
	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/internal/version"
	"github.com/blackcow02/vuln2own/internal/web"
)

func main() {
	log.Printf("vuln2own %s", version.String())
	if path, err := loadDotEnv(); err != nil {
		log.Printf("could not read %s: %v", path, err)
	} else if path != "" {
		log.Printf("loaded environment variables from %s (existing env wins)", path)
	}
	cfg := loadConfig()

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := auth.Seed(ctx, st, cfg.DemoPassword); err != nil {
		log.Fatalf("seed demo users: %v", err)
	}
	if err := st.DeleteExpiredSessions(ctx, time.Now()); err != nil {
		log.Printf("cleanup sessions: %v", err)
	}

	a := auth.New(st, cfg.SecureCookie)

	world, err := evidence.LoadWorld(cfg.SynthDir)
	if err != nil {
		log.Printf("synthetic world not loaded (%v); owner evidence will be empty", err)
		world = nil
	}

	inferCfg := infer.ConfigFromEnv()
	inferCfg.CapturePayloads = cfg.DevTools
	inferCfg.Logger = func(ctx context.Context, rec infer.CallRecord) error {
		return st.RecordModelCall(ctx, store.ModelCall{
			Task:             rec.Task,
			ModelRequested:   rec.ModelRequested,
			ModelServed:      rec.ModelServed,
			Routing:          rec.Routing,
			PromptTokens:     rec.PromptTokens,
			CompletionTokens: rec.CompletionTokens,
			LatencyMs:        rec.LatencyMs,
			OK:               rec.OK,
			Error:            rec.Error,
			StatusCode:       rec.StatusCode,
			RunID:            rec.RunID,
			CaseID:           rec.CaseID,
			SessionID:        rec.SessionID,
			TraceID:          rec.TraceID,
			RequestBody:      rec.RequestBody,
			ResponseBody:     rec.ResponseBody,
			CreatedAt:        time.Now(),
		})
	}
	inferClient, err := infer.New(inferCfg)
	if err != nil {
		log.Fatalf("infer config: %v", err)
	}
	if inferCfg.APIKey == "" {
		log.Printf("FIREWORKS_API_KEY is not set; triage runs will fail until it is")
	}
	log.Printf("model routing: %v", inferClient.EffectiveModels())

	feeds, err := enrich.Load(cfg.FeedsDir)
	if err != nil {
		log.Printf("feeds not loaded (%v); starting empty and refreshing in background", err)
		feeds = enrich.Empty()
	}
	if cfg.FeedsAutoRefresh {
		log.Printf("feeds auto-refresh: on (stale after %dh, FEEDS_AUTO_REFRESH=off to disable)", cfg.FeedsRefreshHours)
		go enrich.AutoRefresh(ctx, feeds, cfg.FeedsDir, time.Duration(cfg.FeedsRefreshHours)*time.Hour, log.Printf)
	} else {
		log.Printf("feeds auto-refresh: off (using bundled feeds in %s)", cfg.FeedsDir)
	}

	newsItems, err := news.Load(cfg.NewsDir)
	if err != nil {
		log.Printf("news feeds not loaded (%v); watch page uses KEV only", err)
	} else if len(newsItems) > 0 {
		log.Printf("news feeds: %d bundled item(s) from %s", len(newsItems), cfg.NewsDir)
	}

	scanSvc := scan.NewService(st, scan.Options{TrivyCacheDir: cfg.TrivyCacheDir, Feeds: feeds})
	caps := scanSvc.Capabilities()
	log.Printf("scanners: trivy=%v scout=%v (bin dir: %s)", caps.Trivy, caps.Scout, scan.DefaultBinDir())
	go scanSvc.WarmTrivyDB(ctx)
	go func() {
		// Refresh the Trivy DB when it is past its NextUpdate time.
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				scanSvc.WarmTrivyDB(ctx)
			}
		}
	}()
	scheduler := scan.NewScheduler(scanSvc, st, 30*time.Second)
	go scheduler.Run(ctx)

	if cfg.APIURL != "" {
		log.Printf("API_URL is set but the remote client is not built yet; using the in-process service")
	}
	appSvc, err := app.New(st, app.Options{
		Model:          inferClient,
		World:          world,
		MaxConcurrency: inferCfg.MaxConcurrency,
		Scan:           scanSvc,
		ModelRouting:   inferClient.EffectiveModels(),
		Feeds:          feeds,
		News:           newsItems,
		ModelKeySet:    inferCfg.APIKey != "",
	})
	if err != nil {
		log.Fatalf("create app: %v", err)
	}
	var svc core.Service = appSvc

	if cfg.DevTools {
		log.Printf("dev tools: on (Ctrl+Alt+F opens the Nexus API call drawer)")
	}
	webHandler, err := web.NewHandler(svc, a, web.WithDevTools(cfg.DevTools))
	if err != nil {
		log.Fatalf("create web handler: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(version.String() + "\n"))
	})
	mux.Handle("/api/", api.NewHandler(svc, a))
	mux.Handle("/", webHandler)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("vuln2own listening on %s (db: %s)", cfg.Addr, cfg.DBPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
