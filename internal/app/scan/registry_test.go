package scan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRegistryClientDockerHub(t *testing.T) {
	const wantDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	var tokenHits, manifestHits atomic.Int32
	var gotAuth, gotAccept, gotMethod, gotScope, gotService string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenHits.Add(1)
			gotService = r.URL.Query().Get("service")
			gotScope = r.URL.Query().Get("scope")
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"token":"test-token"}`)
		case "/v2/library/node/manifests/14":
			manifestHits.Add(1)
			gotMethod = r.Method
			gotAuth = r.Header.Get("Authorization")
			gotAccept = r.Header.Get("Accept")
			w.Header().Set("Docker-Content-Digest", wantDigest)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &RegistryClient{
		HTTPClient:      srv.Client(),
		AuthURL:         srv.URL + "/token",
		HubRegistryBase: srv.URL,
	}
	ref, err := ParseRef("node:14")
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.ResolveDigest(context.Background(), ref)
	if err != nil {
		t.Fatalf("ResolveDigest: %v", err)
	}
	if got != wantDigest {
		t.Errorf("digest = %q, want %q", got, wantDigest)
	}
	if tokenHits.Load() != 1 {
		t.Errorf("token hits = %d, want 1", tokenHits.Load())
	}
	if manifestHits.Load() != 1 {
		t.Errorf("manifest hits = %d, want 1", manifestHits.Load())
	}
	if gotService != "registry.docker.io" {
		t.Errorf("service query = %q, want registry.docker.io", gotService)
	}
	if gotScope != "repository:library/node:pull" {
		t.Errorf("scope query = %q, want repository:library/node:pull", gotScope)
	}
	if gotMethod != http.MethodHead {
		t.Errorf("manifest method = %q, want HEAD", gotMethod)
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization = %q, want Bearer test-token", gotAuth)
	}
	for _, mediaType := range []string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	} {
		if !strings.Contains(gotAccept, mediaType) {
			t.Errorf("Accept header %q missing %q", gotAccept, mediaType)
		}
	}
}

func TestRegistryClientDockerHubAccessTokenFallback(t *testing.T) {
	const wantDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	var gotAuth string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_, _ = fmt.Fprint(w, `{"access_token":"fallback-token"}`)
		case "/v2/library/node/manifests/latest":
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Docker-Content-Digest", wantDigest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &RegistryClient{
		HTTPClient:      srv.Client(),
		AuthURL:         srv.URL + "/token",
		HubRegistryBase: srv.URL,
	}
	ref, err := ParseRef("node")
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.ResolveDigest(context.Background(), ref)
	if err != nil {
		t.Fatalf("ResolveDigest: %v", err)
	}
	if got != wantDigest {
		t.Errorf("digest = %q, want %q", got, wantDigest)
	}
	if gotAuth != "Bearer fallback-token" {
		t.Errorf("Authorization = %q, want Bearer fallback-token", gotAuth)
	}
}

func TestRegistryClientDockerHubSkipAuth(t *testing.T) {
	const wantDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	var tokenHits, manifestHits atomic.Int32
	var gotAuth string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenHits.Add(1)
			http.Error(w, "unexpected auth", http.StatusInternalServerError)
		case "/v2/library/node/manifests/14":
			manifestHits.Add(1)
			gotAuth = r.Header.Get("Authorization")
			w.Header().Set("Docker-Content-Digest", wantDigest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &RegistryClient{
		HTTPClient:      srv.Client(),
		AuthURL:         "",
		HubRegistryBase: srv.URL,
	}
	ref, err := ParseRef("node:14")
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.ResolveDigest(context.Background(), ref)
	if err != nil {
		t.Fatalf("ResolveDigest: %v", err)
	}
	if got != wantDigest {
		t.Errorf("digest = %q, want %q", got, wantDigest)
	}
	if tokenHits.Load() != 0 {
		t.Errorf("token hits = %d, want 0", tokenHits.Load())
	}
	if manifestHits.Load() != 1 {
		t.Errorf("manifest hits = %d, want 1", manifestHits.Load())
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want empty", gotAuth)
	}
}

func TestRegistryClientGenericRegistry(t *testing.T) {
	const wantDigest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	var hits atomic.Int32
	var gotPath, gotMethod, gotAuth string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v2/org/app/manifests/1.0" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Docker-Content-Digest", wantDigest)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "https://")
	ref, err := ParseRef(host + "/org/app:1.0")
	if err != nil {
		t.Fatal(err)
	}
	client := &RegistryClient{
		HTTPClient: srv.Client(),
		AuthURL:    srv.URL + "/token",
	}
	got, err := client.ResolveDigest(context.Background(), ref)
	if err != nil {
		t.Fatalf("ResolveDigest: %v", err)
	}
	if got != wantDigest {
		t.Errorf("digest = %q, want %q", got, wantDigest)
	}
	if hits.Load() != 1 {
		t.Errorf("hits = %d, want 1", hits.Load())
	}
	if gotPath != "/v2/org/app/manifests/1.0" {
		t.Errorf("path = %q", gotPath)
	}
	if gotMethod != http.MethodHead {
		t.Errorf("method = %q, want HEAD", gotMethod)
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want empty", gotAuth)
	}
}

type failTransport struct {
	t *testing.T
}

func (f failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Errorf("unexpected HTTP request")
	return nil, fmt.Errorf("unexpected request")
}

func TestRegistryClientPinnedMakesNoRequest(t *testing.T) {
	client := &RegistryClient{
		HTTPClient: &http.Client{Transport: failTransport{t: t}},
		AuthURL:    "https://example.invalid/token",
	}
	ref, err := ParseRef("node:14@" + testDigest)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.ResolveDigest(context.Background(), ref)
	if err != nil {
		t.Fatalf("ResolveDigest: %v", err)
	}
	if got != testDigest {
		t.Errorf("digest = %q, want %q", got, testDigest)
	}
}

func TestRegistryClientErrors(t *testing.T) {
	t.Run("missing digest header", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		ref, err := ParseRef(host + "/org/app:1.0")
		if err != nil {
			t.Fatal(err)
		}
		client := &RegistryClient{HTTPClient: srv.Client()}
		if _, err := client.ResolveDigest(context.Background(), ref); err == nil {
			t.Fatal("expected error for missing Docker-Content-Digest header")
		}
	})

	t.Run("not found", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		ref, err := ParseRef(host + "/org/app:1.0")
		if err != nil {
			t.Fatal(err)
		}
		client := &RegistryClient{HTTPClient: srv.Client()}
		_, err = client.ResolveDigest(context.Background(), ref)
		if err == nil {
			t.Fatal("expected error for 404")
		}
		if !strings.Contains(err.Error(), "404") {
			t.Errorf("error %q should include status 404", err)
		}
	})

	t.Run("unauthorized generic registry", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		ref, err := ParseRef(host + "/org/app:1.0")
		if err != nil {
			t.Fatal(err)
		}
		client := &RegistryClient{HTTPClient: srv.Client()}
		_, err = client.ResolveDigest(context.Background(), ref)
		if err == nil {
			t.Fatal("expected error for 401")
		}
		if !strings.Contains(err.Error(), "authentication") {
			t.Errorf("error %q should mention authentication", err)
		}
	})

	t.Run("auth failure", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		ref, err := ParseRef("node:14")
		if err != nil {
			t.Fatal(err)
		}
		client := &RegistryClient{
			HTTPClient:      srv.Client(),
			AuthURL:         srv.URL + "/token",
			HubRegistryBase: srv.URL,
		}
		if _, err := client.ResolveDigest(context.Background(), ref); err == nil {
			t.Fatal("expected error for failed auth")
		}
	})

	t.Run("no tag or digest", func(t *testing.T) {
		client := NewRegistryClient()
		if _, err := client.ResolveDigest(context.Background(), Ref{Name: "node"}); err == nil {
			t.Fatal("expected error for ref with no tag or digest")
		}
	})
}
