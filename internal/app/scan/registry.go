package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultRegistryAuthURL  = "https://auth.docker.io/token"
	defaultHubRegistryBase  = "https://registry-1.docker.io"
	dockerHubRegistry       = "registry-1.docker.io"
	manifestAcceptHeader    = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
	defaultRegistryTimeout  = 30 * time.Second
	maxRegistryResponseSize = 1 << 20
)

// DigestResolver resolves a tag to its current manifest digest.
type DigestResolver interface {
	ResolveDigest(ctx context.Context, ref Ref) (string, error)
}

// RegistryClient resolves tags through the OCI/Docker registry v2 manifest API.
type RegistryClient struct {
	HTTPClient      *http.Client // default: 30s timeout client
	AuthURL         string       // default "https://auth.docker.io/token" (Docker Hub anonymous token)
	HubRegistryBase string       // default "https://registry-1.docker.io" (overridable for tests)
}

// NewRegistryClient returns a RegistryClient configured with Docker Hub defaults.
func NewRegistryClient() *RegistryClient {
	return &RegistryClient{
		HTTPClient:      &http.Client{Timeout: defaultRegistryTimeout},
		AuthURL:         defaultRegistryAuthURL,
		HubRegistryBase: defaultHubRegistryBase,
	}
}

// ResolveDigest returns the current manifest digest for ref.
func (c *RegistryClient) ResolveDigest(ctx context.Context, ref Ref) (string, error) {
	if ref.Pinned {
		return ref.Digest, nil
	}
	if ref.Tag == "" {
		return "", fmt.Errorf("resolve digest: image reference has no tag or digest")
	}

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultRegistryTimeout}
	}

	registry, repo := ref.Registry()
	base := ""
	var token string
	if registry == dockerHubRegistry {
		base = c.HubRegistryBase
		if base == "" {
			base = defaultHubRegistryBase
		}
		if c.AuthURL != "" {
			tok, err := c.fetchToken(ctx, client, repo)
			if err != nil {
				return "", fmt.Errorf("resolve digest %s: %w", ref.Raw, err)
			}
			token = tok
		}
	} else {
		base = "https://" + registry
	}

	manifestURL := strings.TrimRight(base, "/") + "/v2/" + repo + "/manifests/" + ref.ManifestRef()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, manifestURL, nil)
	if err != nil {
		return "", fmt.Errorf("resolve digest %s: build request: %w", ref.Raw, err)
	}
	req.Header.Set("Accept", manifestAcceptHeader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve digest %s: %w", ref.Raw, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRegistryResponseSize))

	if registry != dockerHubRegistry && resp.StatusCode == http.StatusUnauthorized {
		return "", fmt.Errorf("resolve digest %s: registry %s requires authentication (401)", ref.Raw, registry)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("resolve digest %s: registry returned status %s", ref.Raw, resp.Status)
	}
	digest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest"))
	if digest == "" {
		return "", fmt.Errorf("resolve digest %s: registry response missing Docker-Content-Digest header (status %s)", ref.Raw, resp.Status)
	}
	return digest, nil
}

func (c *RegistryClient) fetchToken(ctx context.Context, client *http.Client, repo string) (string, error) {
	u, err := url.Parse(c.AuthURL)
	if err != nil {
		return "", fmt.Errorf("parse auth url: %w", err)
	}
	q := u.Query()
	q.Set("service", "registry.docker.io")
	q.Set("scope", "repository:"+repo+":pull")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build auth request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("auth request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRegistryResponseSize))
		return "", fmt.Errorf("auth request returned status %s", resp.Status)
	}
	var payload struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRegistryResponseSize)).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode auth response: %w", err)
	}
	token := payload.Token
	if token == "" {
		token = payload.AccessToken
	}
	if token == "" {
		return "", fmt.Errorf("auth response contained no token")
	}
	return token, nil
}
