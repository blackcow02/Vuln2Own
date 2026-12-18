package scan

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// TrivyVersion is the pinned Trivy release used by the Dockerfile and the
	// in-app installer.
	TrivyVersion = "0.77.0"
	// ScoutVersion is the pinned Docker Scout CLI release for the installer.
	ScoutVersion = "1.30.0"

	defaultTrivyBaseURL = "https://github.com/aquasecurity/trivy/releases/download"
	defaultScoutBaseURL = "https://github.com/docker/scout-cli/releases/download"
	maxInstallBytes     = 300 << 20
)

// DefaultBinDir is where the in-app installer puts downloaded scanner
// binaries (overridable with SCANNER_BIN_DIR).
func DefaultBinDir() string {
	if v := strings.TrimSpace(os.Getenv("SCANNER_BIN_DIR")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", "vuln2own-bin")
	}
	return filepath.Join(home, ".local", "share", "vuln2own", "bin")
}

// Installer downloads pinned, checksum-verified scanner binaries into a
// user-local bin directory (no root required).
type Installer struct {
	HTTPClient   *http.Client
	BinDir       string
	TrivyVersion string
	ScoutVersion string
	TrivyBaseURL string
	ScoutBaseURL string
	GOOS         string
	GOARCH       string
}

// NewInstaller returns an Installer with defaults for this platform.
func NewInstaller(binDir string) *Installer {
	if binDir == "" {
		binDir = DefaultBinDir()
	}
	return &Installer{
		HTTPClient:   &http.Client{Timeout: 10 * time.Minute},
		BinDir:       binDir,
		TrivyVersion: TrivyVersion,
		ScoutVersion: ScoutVersion,
		TrivyBaseURL: defaultTrivyBaseURL,
		ScoutBaseURL: defaultScoutBaseURL,
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
	}
}

func (i *Installer) goos() string {
	if i.GOOS != "" {
		return i.GOOS
	}
	return runtime.GOOS
}

func (i *Installer) goarch() string {
	if i.GOARCH != "" {
		return i.GOARCH
	}
	return runtime.GOARCH
}

func (i *Installer) client() *http.Client {
	if i.HTTPClient != nil {
		return i.HTTPClient
	}
	return http.DefaultClient
}

func (i *Installer) trivyAsset() (asset, member string, err error) {
	switch i.goos() + "/" + i.goarch() {
	case "linux/amd64":
		return "Linux-64bit.tar.gz", "trivy", nil
	case "linux/arm64":
		return "Linux-ARM64.tar.gz", "trivy", nil
	case "darwin/amd64":
		return "macOS-64bit.tar.gz", "trivy", nil
	case "darwin/arm64":
		return "macOS-ARM64.tar.gz", "trivy", nil
	case "windows/amd64":
		return "windows-64bit.zip", "trivy.exe", nil
	default:
		return "", "", fmt.Errorf("trivy install: unsupported platform %s/%s", i.goos(), i.goarch())
	}
}

func (i *Installer) scoutAsset() (asset, member, destName string, err error) {
	ext := ".tar.gz"
	member = "docker-scout"
	destName = "scout"
	if i.goos() == "windows" {
		ext = ".zip"
		member = "docker-scout.exe"
		destName = "scout.exe"
	}
	switch i.goos() + "/" + i.goarch() {
	case "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64":
		return fmt.Sprintf("docker-scout_%s_%s_%s%s", i.scoutVersion(), i.goos(), i.goarch(), ext), member, destName, nil
	default:
		return "", "", "", fmt.Errorf("scout install: unsupported platform %s/%s", i.goos(), i.goarch())
	}
}

func (i *Installer) trivyVersion() string {
	if i.TrivyVersion != "" {
		return i.TrivyVersion
	}
	return TrivyVersion
}

func (i *Installer) scoutVersion() string {
	if i.ScoutVersion != "" {
		return i.ScoutVersion
	}
	return ScoutVersion
}

// InstallTrivy downloads the pinned Trivy release, verifies its SHA-256
// checksum and installs the binary into BinDir. Returns the binary path.
func (i *Installer) InstallTrivy(ctx context.Context) (string, error) {
	asset, member, err := i.trivyAsset()
	if err != nil {
		return "", err
	}
	ver := i.trivyVersion()
	base := i.TrivyBaseURL
	if base == "" {
		base = defaultTrivyBaseURL
	}
	archiveName := "trivy_" + ver + "_" + asset
	kind := "tar.gz"
	destName := "trivy"
	if strings.HasSuffix(asset, ".zip") {
		kind = "zip"
		destName = "trivy.exe"
	}
	url := base + "/v" + ver + "/" + archiveName
	checksumsURL := base + "/v" + ver + "/trivy_" + ver + "_checksums.txt"
	return i.install(ctx, url, checksumsURL, archiveName, kind, member, destName)
}

// InstallScout downloads the pinned Docker Scout CLI release, verifies its
// SHA-256 checksum and installs it as "scout" in BinDir.
func (i *Installer) InstallScout(ctx context.Context) (string, error) {
	asset, member, destName, err := i.scoutAsset()
	if err != nil {
		return "", err
	}
	ver := i.scoutVersion()
	base := i.ScoutBaseURL
	if base == "" {
		base = defaultScoutBaseURL
	}
	kind := "tar.gz"
	if strings.HasSuffix(asset, ".zip") {
		kind = "zip"
	}
	url := base + "/v" + ver + "/" + asset
	checksumsURL := base + "/v" + ver + "/docker-scout_" + ver + "_checksums.txt"
	return i.install(ctx, url, checksumsURL, asset, kind, member, destName)
}

func (i *Installer) install(ctx context.Context, url, checksumsURL, assetName, kind, member, destName string) (string, error) {
	checksums, err := fetchChecksums(ctx, i.client(), checksumsURL)
	if err != nil {
		return "", fmt.Errorf("fetch checksums: %w", err)
	}
	want, ok := checksums[strings.ToLower(assetName)]
	if !ok {
		return "", fmt.Errorf("no checksum listed for %s", assetName)
	}

	if err := os.MkdirAll(i.BinDir, 0o755); err != nil {
		return "", fmt.Errorf("create bin dir: %w", err)
	}
	tmp, err := os.CreateTemp("", "vuln2own-install-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpPath)
	}()

	h := sha256.New()
	written, err := downloadTo(ctx, i.client(), url, io.MultiWriter(tmp, h))
	if err != nil {
		return "", fmt.Errorf("download %s: %w", assetName, err)
	}
	if written == 0 {
		return "", fmt.Errorf("download %s: empty response", assetName)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, want) {
		return "", fmt.Errorf("checksum mismatch for %s", assetName)
	}

	var data []byte
	switch kind {
	case "tar.gz":
		data, err = extractFromTarGz(tmpPath, member)
	case "zip":
		data, err = extractFromZip(tmpPath, member)
	default:
		err = fmt.Errorf("unsupported archive kind %q", kind)
	}
	if err != nil {
		return "", fmt.Errorf("extract %s: %w", assetName, err)
	}
	if len(data) == 0 {
		return "", fmt.Errorf("binary %q missing from %s", member, assetName)
	}

	dest := filepath.Join(i.BinDir, destName)
	out, err := os.CreateTemp(i.BinDir, ".install-*")
	if err != nil {
		return "", err
	}
	outPath := out.Name()
	if _, err := out.Write(data); err != nil {
		out.Close()
		os.Remove(outPath)
		return "", err
	}
	if err := out.Close(); err != nil {
		os.Remove(outPath)
		return "", err
	}
	if err := os.Chmod(outPath, 0o755); err != nil {
		os.Remove(outPath)
		return "", err
	}
	if err := os.Rename(outPath, dest); err != nil {
		os.Remove(outPath)
		return "", err
	}
	return dest, nil
}

func fetchChecksums(ctx context.Context, client *http.Client, url string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		out[strings.ToLower(fields[1])] = strings.ToLower(fields[0])
	}
	return out, nil
}

func downloadTo(ctx context.Context, client *http.Client, url string, dst io.Writer) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxInstallBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxInstallBytes {
		return n, fmt.Errorf("download exceeds %d bytes", maxInstallBytes)
	}
	return n, nil
}

func extractFromTarGz(path, member string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) == member {
			return io.ReadAll(io.LimitReader(tr, maxInstallBytes))
		}
	}
}

func extractFromZip(path, member string) ([]byte, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || filepath.Base(f.Name) != member {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxInstallBytes))
		rc.Close()
		return data, err
	}
	return nil, nil
}
