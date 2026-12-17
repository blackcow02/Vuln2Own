package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

// DetectCapabilities checks PATH for trivy and for the Docker Scout CLI
// (standalone `scout`, or `docker scout`).
func DetectCapabilities() Capabilities {
	var c Capabilities
	if p, err := exec.LookPath("trivy"); err == nil {
		c.Trivy = true
		c.TrivyPath = p
	}
	if p, err := exec.LookPath("scout"); err == nil {
		c.Scout = true
		c.ScoutPath = p
		return c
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
		cmd = exec.CommandContext(runCtx, r.TrivyPath, "image", "--format", "json", "--skip-db-update", ref.Raw)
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
