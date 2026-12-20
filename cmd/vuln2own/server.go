package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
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

// runServer wires the store, service and HTTP routes and serves until ctx is
// cancelled. When ready is non-nil it is called with the bound address once
// the listener is open (used by desktop mode to point the window at it).
func runServer(ctx context.Context, cfg config, ready func(addr string)) error {
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := auth.Seed(ctx, st, cfg.DemoPassword); err != nil {
		return err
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
		return err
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
	if cfg.NewsAutoRefresh {
		log.Printf("news auto-refresh: on (stale after %dh, NEWS_AUTO_REFRESH=off to disable)", cfg.NewsRefreshHours)
	} else {
		log.Printf("news auto-refresh: off (using bundled news in %s, NEWS_AUTO_REFRESH=on to enable)", cfg.NewsDir)
	}

	scanSvc := scan.NewService(st, scan.Options{TrivyCacheDir: cfg.TrivyCacheDir, Feeds: feeds, AllowedImages: cfg.ScanAllowlist})
	if len(cfg.ScanAllowlist) > 0 {
		log.Printf("image scan allowlist: %s (SCAN_ALLOWLIST to change)", strings.Join(cfg.ScanAllowlist, ", "))
	}
	caps := scanSvc.Capabilities()
	log.Printf("scanners: trivy=%v scout=%v (bin dir: %s)", caps.Trivy, caps.Scout, scan.DefaultBinDir())
	go scanSvc.WarmTrivyDB(ctx)
	go func() {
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
		return err
	}
	var svc core.Service = appSvc

	if cfg.NewsAutoRefresh {
		go news.AutoRefresh(ctx, &http.Client{Timeout: 60 * time.Second}, cfg.NewsDir,
			time.Duration(cfg.NewsRefreshHours)*time.Hour, appSvc.SetNews, log.Printf)
	}

	if cfg.DevTools {
		log.Printf("dev tools: on (Ctrl+Alt+F opens the Nexus API call drawer)")
	}
	webHandler, err := web.NewHandler(svc, a, web.WithDevTools(cfg.DevTools))
	if err != nil {
		return err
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

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("vuln2own listening on %s (db: %s)", ln.Addr().String(), cfg.DBPath)
	if ready != nil {
		ready(ln.Addr().String())
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}
