package scan

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func newReleaseServer(t *testing.T, trivyArchive, scoutArchive []byte, trivyAsset, scoutAsset string, badTrivyChecksum bool) *httptest.Server {
	t.Helper()
	trivySum := sha256Hex(trivyArchive)
	if badTrivyChecksum {
		trivySum = strings.Repeat("0", 64)
	}
	trivyChecksums := fmt.Sprintf("%s  trivy_%s_%s\n", trivySum, TrivyVersion, trivyAsset)
	scoutChecksums := fmt.Sprintf("%s  docker-scout_%s_%s\n", sha256Hex(scoutArchive), ScoutVersion, scoutAsset)
	mux := http.NewServeMux()
	mux.HandleFunc("/v"+TrivyVersion+"/trivy_"+TrivyVersion+"_checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(trivyChecksums))
	})
	mux.HandleFunc("/v"+TrivyVersion+"/trivy_"+TrivyVersion+"_"+trivyAsset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(trivyArchive)
	})
	mux.HandleFunc("/v"+ScoutVersion+"/docker-scout_"+ScoutVersion+"_checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(scoutChecksums))
	})
	mux.HandleFunc("/v"+ScoutVersion+"/docker-scout_"+ScoutVersion+"_"+scoutAsset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(scoutArchive)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestInstallTrivy(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // ignore system-installed scanners
	archive := makeTarGz(t, map[string]string{"trivy": "#!/bin/sh\necho trivy\n"})
	srv := newReleaseServer(t, archive, nil, "Linux-64bit.tar.gz", "", false)
	binDir := t.TempDir()
	inst := &Installer{
		HTTPClient:   srv.Client(),
		BinDir:       binDir,
		TrivyVersion: TrivyVersion,
		ScoutVersion: ScoutVersion,
		TrivyBaseURL: srv.URL,
		ScoutBaseURL: srv.URL,
		GOOS:         "linux",
		GOARCH:       "amd64",
	}
	path, err := inst.InstallTrivy(t.Context())
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if path != filepath.Join(binDir, "trivy") {
		t.Fatalf("path = %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read installed: %v", err)
	}
	if string(data) != "#!/bin/sh\necho trivy\n" {
		t.Fatalf("content = %q", data)
	}
	info, _ := os.Stat(path)
	if info.Mode()&0o111 == 0 {
		t.Fatalf("installed binary is not executable: %v", info.Mode())
	}

	caps := DetectCapabilitiesIn(binDir)
	if !caps.Trivy || caps.TrivyPath != path {
		t.Fatalf("capabilities after install: %+v", caps)
	}
}

func TestInstallTrivyChecksumMismatch(t *testing.T) {
	archive := makeTarGz(t, map[string]string{"trivy": "binary"})
	srv := newReleaseServer(t, archive, nil, "Linux-64bit.tar.gz", "", true)
	binDir := t.TempDir()
	inst := &Installer{
		HTTPClient:   srv.Client(),
		BinDir:       binDir,
		TrivyVersion: TrivyVersion,
		ScoutVersion: ScoutVersion,
		TrivyBaseURL: srv.URL,
		ScoutBaseURL: srv.URL,
		GOOS:         "linux",
		GOARCH:       "amd64",
	}
	if _, err := inst.InstallTrivy(t.Context()); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v, want checksum mismatch", err)
	}
	if _, err := os.Stat(filepath.Join(binDir, "trivy")); !os.IsNotExist(err) {
		t.Fatalf("binary should not exist after checksum failure")
	}
}

func TestInstallScout(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // ignore system-installed scanners
	archive := makeTarGz(t, map[string]string{"docker-scout": "scout-binary"})
	srv := newReleaseServer(t, nil, archive, "", "linux_amd64.tar.gz", false)
	binDir := t.TempDir()
	inst := &Installer{
		HTTPClient:   srv.Client(),
		BinDir:       binDir,
		TrivyVersion: TrivyVersion,
		ScoutVersion: ScoutVersion,
		TrivyBaseURL: srv.URL,
		ScoutBaseURL: srv.URL,
		GOOS:         "linux",
		GOARCH:       "amd64",
	}
	path, err := inst.InstallScout(t.Context())
	if err != nil {
		t.Fatalf("install scout: %v", err)
	}
	if path != filepath.Join(binDir, "scout") {
		t.Fatalf("path = %q", path)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "scout-binary" {
		t.Fatalf("content = %q", data)
	}
	caps := DetectCapabilitiesIn(binDir)
	if !caps.Scout || caps.ScoutPath != path {
		t.Fatalf("capabilities after install: %+v", caps)
	}
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInstallTrivyWindowsZip(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	archive := makeZip(t, map[string]string{"trivy.exe": "windows-binary"})
	srv := newReleaseServer(t, archive, nil, "windows-64bit.zip", "", false)
	binDir := t.TempDir()
	inst := &Installer{
		HTTPClient:   srv.Client(),
		BinDir:       binDir,
		TrivyVersion: TrivyVersion,
		ScoutVersion: ScoutVersion,
		TrivyBaseURL: srv.URL,
		ScoutBaseURL: srv.URL,
		GOOS:         "windows",
		GOARCH:       "amd64",
	}
	path, err := inst.InstallTrivy(t.Context())
	if err != nil {
		t.Fatalf("install windows zip: %v", err)
	}
	if path != filepath.Join(binDir, "trivy.exe") {
		t.Fatalf("path = %q", path)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "windows-binary" {
		t.Fatalf("content = %q", data)
	}
}

func TestInstallUnsupportedPlatform(t *testing.T) {
	inst := &Installer{BinDir: t.TempDir(), GOOS: "plan9", GOARCH: "mips"}
	if _, err := inst.InstallTrivy(t.Context()); err == nil {
		t.Fatal("expected unsupported platform error for trivy")
	}
	if _, err := inst.InstallScout(t.Context()); err == nil {
		t.Fatal("expected unsupported platform error for scout")
	}
}

func hasSkipDBUpdate(args []string) bool {
	for _, a := range args {
		if a == "--skip-db-update" {
			return true
		}
	}
	return false
}

func TestTrivyImageArgsDBPresent(t *testing.T) {
	cacheDir := t.TempDir()
	if hasSkipDBUpdate(trivyImageArgs(cacheDir, "node:14")) {
		t.Fatal("args without DB should not skip db update")
	}
	dbDir := filepath.Join(cacheDir, "db")
	if err := os.MkdirAll(dbDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbDir, "trivy.db"), []byte("db"), 0o644); err != nil {
		t.Fatal(err)
	}
	// DB present but no metadata -> treated as stale.
	if hasSkipDBUpdate(trivyImageArgs(cacheDir, "node:14")) {
		t.Fatal("args with stale DB should not skip db update")
	}
	// Fresh metadata (NextUpdate in the future) -> skip db update.
	future := time.Now().Add(12 * time.Hour).UTC().Format(time.RFC3339Nano)
	meta := `{"Version":2,"NextUpdate":"` + future + `"}`
	if err := os.WriteFile(filepath.Join(dbDir, "metadata.json"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasSkipDBUpdate(trivyImageArgs(cacheDir, "node:14")) {
		t.Fatal("args with fresh DB should skip db update")
	}
	// Past NextUpdate -> stale again.
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	meta = `{"Version":2,"NextUpdate":"` + past + `"}`
	if err := os.WriteFile(filepath.Join(dbDir, "metadata.json"), []byte(meta), 0o644); err != nil {
		t.Fatal(err)
	}
	if hasSkipDBUpdate(trivyImageArgs(cacheDir, "node:14")) {
		t.Fatal("args with expired DB metadata should not skip db update")
	}
}
