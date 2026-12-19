//go:build desktop

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

const desktopBuilt = true

var errDesktopNotBuilt = errors.New("desktop mode not built (build with -tags desktop)")

// launcherHandler serves a tiny page that navigates the webview to the local
// HTTP server started by runDesktop. Wails v2 windows load from the asset
// server rather than an arbitrary URL, so this redirect bridges the two while
// keeping cookies, htmx and SSE on a real loopback HTTP origin.
func launcherHandler(addr string) http.Handler {
	target := "http://" + addr + "/"
	page := fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"><title>Vuln2Own</title>
<meta http-equiv="refresh" content="0;url=%s">
<style>body{background:#0d0d0d;color:#f0efec;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}</style>
</head><body><p>Starting Vuln2Own…</p><script>location.replace(%q);</script></body></html>`, target, target)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	})
}

// runDesktop starts the Vuln2Own web server on an ephemeral loopback port and
// opens it in a native Wails window.
func runDesktop(ctx context.Context, cfg config) error {
	cfg.Addr = "127.0.0.1:0"
	// Loopback HTTP: secure cookies would prevent sign-in.
	cfg.SecureCookie = false

	serverCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	addrCh := make(chan string, 1)
	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := runServer(serverCtx, cfg, func(addr string) { addrCh <- addr })
		if err != nil {
			errCh <- err
		}
	}()

	var addr string
	select {
	case addr = <-addrCh:
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
	log.Printf("desktop window opening http://%s/", addr)

	err := wails.Run(&options.App{
		Title:            "Vuln2Own",
		Width:            1440,
		Height:           900,
		MinWidth:         1024,
		MinHeight:        700,
		BackgroundColour: &options.RGBA{R: 13, G: 13, B: 13, A: 255},
		AssetServer:      &assetserver.Options{Handler: launcherHandler(addr)},
	})
	cancel()
	wg.Wait()
	return err
}
