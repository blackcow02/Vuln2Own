package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrScannerUnavailable is returned when a requested scanner binary is not
// present on this machine.
var ErrScannerUnavailable = errors.New("scanner unavailable")

// Capabilities reports which scanners are usable on this machine.
type Capabilities struct {
	Trivy          bool
	TrivyPath      string
	Scout          bool
	ScoutPath      string
	ScoutViaDocker bool
}

// DetectCapabilities checks PATH and the managed bin directory for trivy and
// for the Docker Scout CLI (standalone `scout`/`docker-scout`, or
// `docker scout`).
func DetectCapabilities() Capabilities {
	return DetectCapabilitiesIn(DefaultBinDir())
}

// DetectCapabilitiesIn is DetectCapabilities with an explicit managed bin
// directory for user-local installed scanners.
func DetectCapabilitiesIn(binDir string) Capabilities {
	var c Capabilities
	if p, err := exec.LookPath("trivy"); err == nil {
		c.Trivy = true
		c.TrivyPath = p
	} else if p := findInDir(binDir, "trivy"); p != "" {
		c.Trivy = true
		c.TrivyPath = p
	}

	for _, name := range []string{"scout", "docker-scout"} {
		if p, err := exec.LookPath(name); err == nil {
			c.Scout = true
			c.ScoutPath = p
			return c
		}
		if p := findInDir(binDir, name); p != "" {
			c.Scout = true
			c.ScoutPath = p
			return c
		}
	}
	if p, err := exec.LookPath("docker"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, p, "scout", "version").Run(); err == nil {
			c.Scout = true
			c.ScoutPath = p
			c.ScoutViaDocker = true
		}
	}
	return c
}

func findInDir(dir, name string) string {
	if dir == "" {
		return ""
	}
	for _, candidate := range []string{name, name + ".exe"} {
		p := filepath.Join(dir, candidate)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// trivyCacheDir returns the effective Trivy cache directory.
func trivyCacheDir(configured string) string {
	if configured != "" {
		return configured
	}
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "trivy")
	}
	return ""
}

// trivyDBPresent reports whether the Trivy vulnerability DB is already in the
// cache directory.
func trivyDBPresent(configuredCacheDir string) bool {
	dir := trivyCacheDir(configuredCacheDir)
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "db", "trivy.db"))
	return err == nil && !info.IsDir() && info.Size() > 0
}

// trivyDBStale reports whether the cached Trivy DB is past its NextUpdate
// time (from Trivy's db/metadata.json). A missing or unreadable metadata file
// counts as stale so Trivy can refresh it.
func trivyDBStale(configuredCacheDir string) bool {
	dir := trivyCacheDir(configuredCacheDir)
	if dir == "" {
		return true
	}
	data, err := os.ReadFile(filepath.Join(dir, "db", "metadata.json"))
	if err != nil {
		return true
	}
	var meta struct {
		NextUpdate string `json:"NextUpdate"`
	}
	if err := json.Unmarshal(data, &meta); err != nil || meta.NextUpdate == "" {
		return true
	}
	next, err := time.Parse(time.RFC3339Nano, meta.NextUpdate)
	if err != nil {
		return true
	}
	return time.Now().After(next)
}

// trivyDBFresh reports whether the DB is present and not past NextUpdate.
func trivyDBFresh(configuredCacheDir string) bool {
	return trivyDBPresent(configuredCacheDir) && !trivyDBStale(configuredCacheDir)
}

// trivyImageArgs builds the trivy argument list. --skip-db-update is only
// passed when the DB is present and fresh; otherwise Trivy downloads or
// refreshes it during the scan.
func trivyImageArgs(cacheDir string, rawRef string) []string {
	args := []string{"image", "--format", "json"}
	if trivyDBFresh(cacheDir) {
		args = append(args, "--skip-db-update")
	}
	return append(args, rawRef)
}

// ScoutCreds are the Docker Hub credentials used by Docker Scout.
type ScoutCreds struct {
	Username string
	Password string
}

// Runner executes one scanner against an image and returns the raw report.
type Runner interface {
	Run(ctx context.Context, scanner string, ref Ref, creds ScoutCreds) ([]byte, error)
}

// ExecRunner runs the real trivy and docker scout binaries using argument
// lists (never a shell).
type ExecRunner struct {
	TrivyPath      string
	ScoutPath      string
	ScoutViaDocker bool
	TrivyCacheDir  string
	Timeout        time.Duration
	MaxOutputBytes int64
}

// Run executes the requested scanner.
func (r *ExecRunner) Run(ctx context.Context, scanner string, ref Ref, creds ScoutCreds) ([]byte, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		cmd  *exec.Cmd
		env  []string
		name string
	)
	switch scanner {
	case "trivy":
		if r.TrivyPath == "" {
			return nil, fmt.Errorf("%w: trivy", ErrScannerUnavailable)
		}
		name = "trivy"
		cmd = exec.CommandContext(runCtx, r.TrivyPath, trivyImageArgs(r.TrivyCacheDir, ref.Raw)...)
		if r.TrivyCacheDir != "" {
			env = append(env, "TRIVY_CACHE_DIR="+r.TrivyCacheDir)
		}
	case "scout":
		if r.ScoutPath == "" {
			return nil, fmt.Errorf("%w: scout", ErrScannerUnavailable)
		}
		name = "scout"
		args := []string{"cves", "--format", "sarif", "registry://" + ref.Raw}
		if r.ScoutViaDocker {
			args = append([]string{"scout"}, args...)
		}
		cmd = exec.CommandContext(runCtx, r.ScoutPath, args...)
		if creds.Username != "" {
			env = append(env, "DOCKER_SCOUT_HUB_USER="+creds.Username)
		}
		if creds.Password != "" {
			env = append(env, "DOCKER_SCOUT_HUB_PASSWORD="+creds.Password)
		}
	default:
		return nil, fmt.Errorf("%w: unknown scanner %q", ErrScannerUnavailable, scanner)
	}

	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%s: pipe: %w", name, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%s: start: %w", name, err)
	}
	limit := r.MaxOutputBytes
	if limit <= 0 {
		limit = 64 << 20
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	waitErr := cmd.Wait()
	if runCtx.Err() != nil {
		return nil, fmt.Errorf("%s: %w", name, runCtx.Err())
	}
	if readErr != nil {
		return nil, fmt.Errorf("%s: read output: %w", name, readErr)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: output exceeds %d bytes", name, limit)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, waitErr, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}
