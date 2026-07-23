// Copyright 2026, Pulumi Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Adapted from OpenTofu internal/getproviders/http_mirror_source.go (v1.11.4).
// This is a bridge-authored adaptation of the OpenTofu HTTP mirror protocol
// client, not a generated file. Key differences from OpenTofu's version:
//   - Accepts both http and https base URLs (OpenTofu requires https only).
//   - Constructor takes a string URL instead of *url.URL.
//   - Strips Authorization header on redirects to a different host.
//   - PackageMeta.Location.(PackageHTTPURL).ClientBuilder attaches auth
//     only when the archive host matches the mirror host.
//   - Does not use disco for service discovery.

package getproviders

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/opentofu/svchost"
	"github.com/opentofu/svchost/svcauth"

	"github.com/pulumi/pulumi-terraform-bridge/v3/pkg/vendored/opentofu/addrs"
)

// MirrorSource is a Source that reads provider metadata from a provider
// mirror accessible over the HTTP provider mirror protocol.
type MirrorSource struct {
	baseURL    *url.URL
	creds      svcauth.CredentialsSource
	httpClient *retryablehttp.Client
}

var _ Source = (*MirrorSource)(nil)

// NewMirrorSource constructs a new MirrorSource for the given base URL.
// The URL must use the http or https scheme. A trailing slash is appended
// if not already present so that path joins resolve correctly.
//
// creds may be nil if no authentication is needed.
// httpClient may be nil, in which case a default retryable client is used.
func NewMirrorSource(baseURL string, creds svcauth.CredentialsSource, httpClient *retryablehttp.Client) (*MirrorSource, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid mirror base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported mirror URL scheme %q: only http and https are supported", u.Scheme)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}

	// Always build a fresh retryablehttp.Client. Do not shallow-copy a
	// caller-provided *retryablehttp.Client — it embeds sync.Once fields and
	// triggers go vet copylocks.
	client := retryablehttp.NewClient()
	if httpClient == nil {
		client.RetryMax = 2
		client.Logger = log.Default()
	} else {
		client.RetryMax = httpClient.RetryMax
		client.RetryWaitMin = httpClient.RetryWaitMin
		client.RetryWaitMax = httpClient.RetryWaitMax
		client.Logger = httpClient.Logger
		client.Backoff = httpClient.Backoff
		client.CheckRetry = httpClient.CheckRetry
		if httpClient.HTTPClient != nil {
			httpClientCopy := *httpClient.HTTPClient
			client.HTTPClient = &httpClientCopy
		}
	}
	httpClient = client

	// Install a CheckRedirect that strips the Authorization header when
	// following redirects to a different host.
	originalHost := u.Host
	httpClient.HTTPClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 10 {
			return fmt.Errorf("too many redirects")
		}
		if !strings.EqualFold(req.URL.Host, originalHost) {
			req.Header.Del("Authorization")
		}
		return nil
	}

	return &MirrorSource{
		baseURL:    u,
		creds:      creds,
		httpClient: httpClient,
	}, nil
}

// AvailableVersions retrieves the available versions for the given provider
// from the mirror.
func (s *MirrorSource) AvailableVersions(ctx context.Context, provider addrs.Provider) (VersionList, Warnings, error) {
	endpointPath := path.Join(
		provider.Hostname.String(),
		provider.Namespace,
		provider.Type,
		"index.json",
	)

	statusCode, body, finalURL, err := s.get(ctx, endpointPath)
	defer func() {
		if body != nil {
			body.Close()
		}
	}()
	if err != nil {
		return nil, nil, s.errQueryFailed(provider, err)
	}

	switch statusCode {
	case http.StatusOK:
		// OK
	case http.StatusNotFound:
		return nil, nil, s.errProviderNotFound(provider)
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, nil, s.errUnauthorized(finalURL)
	default:
		return nil, nil, s.errQueryFailed(provider, fmt.Errorf("server returned unsuccessful status %d", statusCode))
	}

	type ResponseBody struct {
		Versions map[string]struct{} `json:"versions"`
	}
	var bodyContent ResponseBody

	dec := json.NewDecoder(body)
	if err := dec.Decode(&bodyContent); err != nil {
		return nil, nil, s.errQueryFailed(provider, fmt.Errorf("invalid response content from mirror server: %w", err))
	}

	if len(bodyContent.Versions) == 0 {
		return nil, nil, nil
	}
	ret := make(VersionList, 0, len(bodyContent.Versions))
	for versionStr := range bodyContent.Versions {
		version, err := ParseVersion(versionStr)
		if err != nil {
			log.Printf("[WARN] Ignoring invalid %s version string %q in provider mirror response", provider, versionStr)
			continue
		}
		ret = append(ret, version)
	}

	ret.Sort()
	return ret, nil, nil
}

// PackageMeta retrieves metadata for the requested provider package
// from the mirror.
func (s *MirrorSource) PackageMeta(ctx context.Context, provider addrs.Provider, version Version, target Platform) (PackageMeta, error) {
	endpointPath := path.Join(
		provider.Hostname.String(),
		provider.Namespace,
		provider.Type,
		version.String()+".json",
	)

	statusCode, body, finalURL, err := s.get(ctx, endpointPath)
	defer func() {
		if body != nil {
			body.Close()
		}
	}()
	if err != nil {
		return PackageMeta{}, s.errQueryFailed(provider, err)
	}

	switch statusCode {
	case http.StatusOK:
		// OK
	case http.StatusNotFound:
		return PackageMeta{}, s.errQueryFailed(provider, fmt.Errorf(
			"provider mirror does not have archive index for previously-reported %s version %s",
			provider, version,
		))
	case http.StatusUnauthorized, http.StatusForbidden:
		return PackageMeta{}, s.errUnauthorized(finalURL)
	default:
		return PackageMeta{}, s.errQueryFailed(provider, fmt.Errorf("server returned unsuccessful status %d", statusCode))
	}

	type ResponseArchiveMeta struct {
		RelativeURL string   `json:"url"`
		Hashes      []string `json:"hashes"`
	}
	type ResponseBody struct {
		Archives map[string]*ResponseArchiveMeta `json:"archives"`
	}
	var bodyContent ResponseBody

	dec := json.NewDecoder(body)
	if err := dec.Decode(&bodyContent); err != nil {
		return PackageMeta{}, s.errQueryFailed(provider, fmt.Errorf("invalid response content from mirror server: %w", err))
	}

	archiveMeta, ok := bodyContent.Archives[target.String()]
	if !ok {
		return PackageMeta{}, ErrPlatformNotSupported{
			Provider:  provider,
			Version:   version,
			Platform:  target,
			MirrorURL: s.baseURL,
		}
	}

	relURL, err := url.Parse(archiveMeta.RelativeURL)
	if err != nil {
		return PackageMeta{}, s.errQueryFailed(
			provider,
			fmt.Errorf("provider mirror returned invalid URL %q: %w", archiveMeta.RelativeURL, err),
		)
	}
	absURL := finalURL.ResolveReference(relURL)

	mirrorHost := s.baseURL.Host
	archiveHost := absURL.Host
	archiveIsSameHost := strings.EqualFold(archiveHost, mirrorHost)

	ret := PackageMeta{
		Provider:       provider,
		Version:        version,
		TargetPlatform: target,
		Location: PackageHTTPURL{
			URL: absURL.String(),
			ClientBuilder: s.buildArchiveClient(archiveIsSameHost),
		},
		Filename: path.Base(absURL.Path),
	}

	if len(archiveMeta.Hashes) > 0 {
		hashes := make([]Hash, 0, len(archiveMeta.Hashes))
		for _, hashStr := range archiveMeta.Hashes {
			hash, err := ParseHash(hashStr)
			if err != nil {
				return PackageMeta{}, s.errQueryFailed(
					provider,
					fmt.Errorf("provider mirror returned invalid provider hash %q: %w", hashStr, err),
				)
			}
			hashes = append(hashes, hash)
		}
		ret.Authentication = NewPackageHashAuthentication(target, hashes)
	}

	return ret, nil
}

// ForDisplay returns a string description of the mirror source.
func (s *MirrorSource) ForDisplay(provider addrs.Provider) string {
	return "provider mirror at " + s.baseURL.String()
}

// buildArchiveClient returns a ClientBuilder function for PackageHTTPURL.
// If sameHost is true, the returned client will attach mirror credentials
// to archive download requests. If false, no credentials are attached.
func (s *MirrorSource) buildArchiveClient(sameHost bool) func(ctx context.Context) *retryablehttp.Client {
	return func(ctx context.Context) *retryablehttp.Client {
		client := retryablehttp.NewClient()
		client.RetryMax = 3
		client.Logger = log.Default()

		if sameHost && s.creds != nil {
			mirrorHost := s.baseURL.Host
			originalTransport := client.HTTPClient.Transport
			if originalTransport == nil {
				originalTransport = http.DefaultTransport
			}
			client.HTTPClient.Transport = &authInjectingTransport{
				base:       originalTransport,
				creds:      s.creds,
				mirrorHost: mirrorHost,
			}
		}

		return client
	}
}

// authInjectingTransport injects credentials into requests whose host
// matches the mirror host.
type authInjectingTransport struct {
	base       http.RoundTripper
	creds      svcauth.CredentialsSource
	mirrorHost string
}

func (t *authInjectingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.EqualFold(req.URL.Host, t.mirrorHost) {
		hostname, err := svchost.ForComparison(t.mirrorHost)
		if err == nil {
			hostCreds, err := t.creds.ForHost(req.Context(), hostname)
			if err == nil && hostCreds != nil {
				hostCreds.PrepareRequest(req)
			}
		}
	}
	return t.base.RoundTrip(req)
}

// mirrorHostCredentials returns the HostCredentials for the mirror's base URL host.
func (s *MirrorSource) mirrorHostCredentials(ctx context.Context) (svcauth.HostCredentials, error) {
	if s.creds == nil {
		return nil, nil
	}

	raw := s.baseURL.Host
	portPortion := ""
	if colonPos := strings.Index(raw, ":"); colonPos != -1 {
		raw, portPortion = raw[:colonPos], raw[colonPos:]
	}

	hostname, err := svchost.ForComparison(raw + portPortion)
	if err != nil {
		return nil, fmt.Errorf("invalid provider mirror base URL host %s: %w", s.baseURL.Host, err)
	}

	return s.creds.ForHost(ctx, hostname)
}

// get performs an HTTP GET for a JSON endpoint at the given relative path.
func (s *MirrorSource) get(ctx context.Context, relativePath string) (statusCode int, body io.ReadCloser, finalURL *url.URL, retErr error) {
	endpointPath, err := url.Parse(relativePath)
	if err != nil {
		return 0, nil, nil, err
	}
	endpointURL := s.baseURL.ResolveReference(endpointPath)

	req, err := retryablehttp.NewRequest("GET", endpointURL.String(), nil)
	if err != nil {
		return 0, nil, endpointURL, err
	}
	req = req.WithContext(ctx)

	creds, err := s.mirrorHostCredentials(ctx)
	if err != nil {
		return 0, nil, endpointURL, fmt.Errorf("failed to determine request credentials: %w", err)
	}
	if creds != nil {
		creds.PrepareRequest(req.Request)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, endpointURL, err
	}
	defer func() {
		if body == nil {
			resp.Body.Close()
		}
	}()

	finalURL = resp.Request.URL

	if resp.StatusCode == http.StatusOK {
		ct := resp.Header.Get("Content-Type")
		if ct != "" && !strings.HasPrefix(ct, "application/json") {
			// Be lenient: accept responses without Content-Type or with
			// application/json (possibly with charset parameter).
			// Only reject clearly wrong types.
			mt := strings.SplitN(ct, ";", 2)[0]
			mt = strings.TrimSpace(mt)
			if mt != "application/json" {
				return 0, nil, finalURL, fmt.Errorf("response has invalid Content-Type %q: must be application/json", ct)
			}
		}
		body = resp.Body
	}

	return resp.StatusCode, body, finalURL, nil
}

// errProviderNotFound returns an ErrProviderNotFound, with an extra hint
// when the provider is on registry.opentofu.org suggesting that the user
// may need to qualify with registry.terraform.io.
func (s *MirrorSource) errProviderNotFound(provider addrs.Provider) error {
	err := ErrProviderNotFound{
		Provider: provider,
	}
	if provider.Hostname.String() == "registry.opentofu.org" {
		return fmt.Errorf(
			"%w; if this provider is only published on the Terraform registry, "+
				"try qualifying it as registry.terraform.io/%s/%s",
			err, provider.Namespace, provider.Type,
		)
	}
	return err
}

func (s *MirrorSource) errQueryFailed(provider addrs.Provider, err error) error {
	if err == context.Canceled {
		return ErrRequestCanceled{}
	}
	return ErrQueryFailed{
		Provider:  provider,
		Wrapped:   err,
		MirrorURL: s.baseURL,
	}
}

func (s *MirrorSource) errUnauthorized(finalURL *url.URL) error {
	raw := finalURL.Host
	portPortion := ""
	if colonPos := strings.Index(raw, ":"); colonPos != -1 {
		raw, portPortion = raw[:colonPos], raw[colonPos:]
	}
	hostname, err := svchost.ForComparison(raw + portPortion)
	if err != nil {
		return fmt.Errorf("invalid credentials for %s", finalURL)
	}
	return ErrUnauthorized{
		Hostname:        hostname,
		HaveCredentials: true,
	}
}
