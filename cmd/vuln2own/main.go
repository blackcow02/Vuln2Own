// Command vuln2own is the single binary: it wires config, store, the Service
// implementation and the HTTP routes, and switches between the in-process
// Service and the remote HTTP client based on API_URL.
//
// Usage:
//
//	vuln2own [serve]   run the web server (default in server-only builds)
//	vuln2own           open the desktop app (desktop builds)
//	vuln2own version   print the version
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/blackcow02/vuln2own/internal/version"
)

type runMode int

const (
	modeServe runMode = iota
	modeDesktop
	modeVersion
)

// modeForArgs maps CLI arguments to a run mode. Bare invocation opens the
// desktop app when built with the desktop tag, otherwise serves the web UI.
func modeForArgs(args []string, desktopBuilt bool) (runMode, error) {
	if len(args) == 0 {
		if desktopBuilt {
			return modeDesktop, nil
		}
		return modeServe, nil
	}
	switch args[0] {
	case "serve":
		return modeServe, nil
	case "version", "--version", "-version", "-v":
		return modeVersion, nil
	case "desktop":
		if desktopBuilt {
			return modeDesktop, nil
		}
		return 0, errDesktopNotBuilt
	default:
		return 0, fmt.Errorf("unknown command %q (usage: vuln2own [serve|desktop|version])", args[0])
	}
}

func main() {
	mode, err := modeForArgs(os.Args[1:], desktopBuilt)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if mode == modeVersion {
		fmt.Println(version.String())
		return
	}

	log.Printf("vuln2own %s", version.String())
	if path, err := loadDotEnv(); err != nil {
		log.Printf("could not read %s: %v", path, err)
	} else if path != "" {
		log.Printf("loaded environment variables from %s (existing env wins)", path)
	}
	cfg := loadConfig()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch mode {
	case modeServe:
		if err := runServer(ctx, cfg, nil); err != nil {
			log.Fatalf("server: %v", err)
		}
	case modeDesktop:
		if err := runDesktop(ctx, cfg); err != nil {
			if errors.Is(err, errDesktopNotBuilt) {
				log.Printf("desktop mode is not built in this binary; starting the web server (use `serve` explicitly to silence this)")
				if err := runServer(ctx, cfg, nil); err != nil {
					log.Fatalf("server: %v", err)
				}
				return
			}
			log.Fatalf("desktop: %v", err)
		}
	}
}
