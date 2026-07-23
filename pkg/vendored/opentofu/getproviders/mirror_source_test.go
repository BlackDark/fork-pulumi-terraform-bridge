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

package getproviders

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/opentofu/svchost"
	"github.com/opentofu/svchost/svcauth"
	"github.com/pulumi/pulumi-terraform-bridge/v3/pkg/vendored/opentofu/addrs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mustHostname normalizes a hostname for comparison, panicking on error.
func mustHostname(s string) svchost.Hostname {
	h, err := svchost.ForComparison(s)
	if err != nil {
		panic(fmt.Sprintf("invalid hostname %q: %v", s, err))
	}
	return h
}

func TestMirrorSource_AvailableVersions(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":{"3.5.1":{}, "3.6.0":{}}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	vers, _, err := src.AvailableVersions(context.Background(), addr)
	require.NoError(t, err)
	require.True(t, vers.Set().Has(MustParseVersion("3.5.1")))
	require.True(t, vers.Set().Has(MustParseVersion("3.6.0")))
}

func TestMirrorSource_PackageMeta_RelativeURL(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/3.5.1.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"archives": {
				"linux_amd64": {
					"url": "terraform-provider-random_3.5.1_linux_amd64.zip"
				}
			}
		}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}

	meta, err := src.PackageMeta(context.Background(), addr, MustParseVersion("3.5.1"), Platform{OS: "linux", Arch: "amd64"})
	require.NoError(t, err)

	loc, ok := meta.Location.(PackageHTTPURL)
	require.True(t, ok, "expected PackageHTTPURL location")
	require.Contains(t, loc.URL, srv.URL)
	require.Contains(t, loc.URL, "terraform-provider-random_3.5.1_linux_amd64.zip")
	require.Equal(t, "terraform-provider-random_3.5.1_linux_amd64.zip", meta.Filename)
}

func TestMirrorSource_PackageMeta_AbsoluteURL(t *testing.T) {
	absURL := "https://cdn.example.com/providers/terraform-provider-random_3.5.1_linux_amd64.zip"
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/3.5.1.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fmt.Sprintf(`{
			"archives": {
				"linux_amd64": {
					"url": %q
				}
			}
		}`, absURL)))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	meta, err := src.PackageMeta(context.Background(), addr, MustParseVersion("3.5.1"), Platform{OS: "linux", Arch: "amd64"})
	require.NoError(t, err)

	loc, ok := meta.Location.(PackageHTTPURL)
	require.True(t, ok)
	require.Equal(t, absURL, loc.URL)
}

func TestMirrorSource_PackageMeta_ClientBuilder(t *testing.T) {
	token := "test-mirror-token"

	t.Run("same-host archive gets auth via ClientBuilder", func(t *testing.T) {
		var archiveAuth atomic.Value

		mux := http.NewServeMux()
		mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/3.5.1.json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"archives": {
					"linux_amd64": {
						"url": "terraform-provider-random_3.5.1_linux_amd64.zip"
					}
				}
			}`))
		})
		mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/terraform-provider-random_3.5.1_linux_amd64.zip", func(w http.ResponseWriter, r *http.Request) {
			archiveAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		mirrorHost := strings.TrimPrefix(srv.URL, "http://")
		creds := svcauth.StaticCredentialsSource(map[svchost.Hostname]svcauth.HostCredentials{
			mustHostname(mirrorHost): svcauth.HostCredentialsToken(token),
		})

		src, err := NewMirrorSource(srv.URL+"/providers/", creds, nil)
		require.NoError(t, err)

		addr := addrs.Provider{
			Hostname:  mustHostname("registry.terraform.io"),
			Namespace: "hashicorp",
			Type:      "random",
		}
		meta, err := src.PackageMeta(context.Background(), addr, MustParseVersion("3.5.1"), Platform{OS: "linux", Arch: "amd64"})
		require.NoError(t, err)

		loc, ok := meta.Location.(PackageHTTPURL)
		require.True(t, ok)
		require.NotNil(t, loc.ClientBuilder, "ClientBuilder must be set")

		// Use the ClientBuilder to make a request to the same-host archive
		client := loc.ClientBuilder(context.Background())
		resp, err := client.Get(loc.URL)
		require.NoError(t, err)
		resp.Body.Close()

		got := archiveAuth.Load()
		require.NotNil(t, got)
		assert.Equal(t, "Bearer "+token, got.(string), "same-host archive must get auth")
	})

	t.Run("different-host absolute archive does not get auth", func(t *testing.T) {
		var archiveAuth atomic.Value

		// External CDN (different host) that receives the archive download.
		cdnMux := http.NewServeMux()
		cdnMux.HandleFunc("/providers/random_3.5.1_linux_amd64.zip", func(w http.ResponseWriter, r *http.Request) {
			archiveAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		})
		cdnSrv := httptest.NewServer(cdnMux)
		t.Cleanup(cdnSrv.Close)

		mux := http.NewServeMux()
		mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/3.5.1.json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(fmt.Sprintf(`{
				"archives": {
					"linux_amd64": {
						"url": %q
					}
				}
			}`, cdnSrv.URL+"/providers/random_3.5.1_linux_amd64.zip")))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)

		mirrorHost := strings.TrimPrefix(srv.URL, "http://")
		creds := svcauth.StaticCredentialsSource(map[svchost.Hostname]svcauth.HostCredentials{
			mustHostname(mirrorHost): svcauth.HostCredentialsToken(token),
		})

		src, err := NewMirrorSource(srv.URL+"/providers/", creds, nil)
		require.NoError(t, err)

		addr := addrs.Provider{
			Hostname:  mustHostname("registry.terraform.io"),
			Namespace: "hashicorp",
			Type:      "random",
		}
		meta, err := src.PackageMeta(context.Background(), addr, MustParseVersion("3.5.1"), Platform{OS: "linux", Arch: "amd64"})
		require.NoError(t, err)

		loc, ok := meta.Location.(PackageHTTPURL)
		require.True(t, ok)
		require.NotNil(t, loc.ClientBuilder)

		// Use the ClientBuilder to make a request to the different-host archive
		client := loc.ClientBuilder(context.Background())
		resp, err := client.Get(loc.URL)
		require.NoError(t, err)
		resp.Body.Close()

		got := archiveAuth.Load()
		if got != nil {
			assert.Empty(t, got.(string), "different-host archive must NOT get auth")
		}
	})
}

func TestMirrorSource_ProviderNotFound_404(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "nonexistent",
	}
	_, _, err = src.AvailableVersions(context.Background(), addr)
	require.Error(t, err)

	var notFound ErrProviderNotFound
	require.ErrorAs(t, err, &notFound)
}

func TestMirrorSource_404ErrorHint(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.opentofu.org"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	_, _, err = src.AvailableVersions(context.Background(), addr)
	require.Error(t, err)
	require.Contains(t, err.Error(), "registry.terraform.io")
}

func TestMirrorSource_Unauthorized_401_403(t *testing.T) {
	for _, code := range []int{401, 403} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(code)
			})
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)

			src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
			require.NoError(t, err)

			addr := addrs.Provider{
				Hostname:  mustHostname("registry.terraform.io"),
				Namespace: "hashicorp",
				Type:      "random",
			}
			_, _, err = src.AvailableVersions(context.Background(), addr)
			require.Error(t, err)

			var unauth ErrUnauthorized
			require.ErrorAs(t, err, &unauth)
		})
	}
}

func TestMirrorSource_PlatformMissing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/3.5.1.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"archives": {
				"linux_amd64": {
					"url": "terraform-provider-random_3.5.1_linux_amd64.zip"
				}
			}
		}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	_, err = src.PackageMeta(context.Background(), addr, MustParseVersion("3.5.1"), Platform{OS: "windows", Arch: "arm64"})
	require.Error(t, err)

	var platErr ErrPlatformNotSupported
	require.ErrorAs(t, err, &platErr)
}

func TestMirrorSource_TrailingSlashNormalize(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":{"1.0.0":{}}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// No trailing slash
	src, err := NewMirrorSource(srv.URL+"/providers", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	vers, _, err := src.AvailableVersions(context.Background(), addr)
	require.NoError(t, err)
	require.True(t, 	vers.Set().Has(MustParseVersion("1.0.0")))
}

func TestMirrorSource_HTTPBaseAccepted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":{"1.0.0":{}}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	vers, _, err := src.AvailableVersions(context.Background(), addr)
	require.NoError(t, err)
	require.True(t, 	vers.Set().Has(MustParseVersion("1.0.0")))
}

func TestMirrorSource_InvalidScheme(t *testing.T) {
	_, err := NewMirrorSource("ftp://mirror.example.com/providers/", nil, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "ftp")
}

func TestMirrorSource_WithCredentials_Integration(t *testing.T) {
	token := "super-secret-token"

	var indexAuthHeader, versionAuthHeader atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
		indexAuthHeader.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":{"3.5.1":{}}}`))
	})
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/3.5.1.json", func(w http.ResponseWriter, r *http.Request) {
		versionAuthHeader.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"archives": {
				"linux_amd64": {
					"url": "terraform-provider-random_3.5.1_linux_amd64.zip"
				}
			}
		}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mirrorHost := strings.TrimPrefix(srv.URL, "http://")
	creds := svcauth.StaticCredentialsSource(map[svchost.Hostname]svcauth.HostCredentials{
		mustHostname(mirrorHost): svcauth.HostCredentialsToken(token),
	})

	src, err := NewMirrorSource(srv.URL+"/providers/", creds, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}

	_, _, err = src.AvailableVersions(context.Background(), addr)
	require.NoError(t, err)
	assert.Equal(t, "Bearer "+token, indexAuthHeader.Load().(string))

	_, err = src.PackageMeta(context.Background(), addr, MustParseVersion("3.5.1"), Platform{OS: "linux", Arch: "amd64"})
	require.NoError(t, err)
	assert.Equal(t, "Bearer "+token, versionAuthHeader.Load().(string))
}

func TestMirrorSource_RedirectDoesNotLeakToken(t *testing.T) {
	token := "secret-token-do-not-leak"

	var redirectedAuth atomic.Value

	targetMux := http.NewServeMux()
	targetMux.HandleFunc("/redirected/index.json", func(w http.ResponseWriter, r *http.Request) {
		redirectedAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":{"1.0.0":{}}}`))
	})
	targetSrv := httptest.NewServer(targetMux)
	t.Cleanup(targetSrv.Close)

	mirrorMux := http.NewServeMux()
	mirrorMux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/redirected/index.json", http.StatusFound)
	})
	mirrorSrv := httptest.NewServer(mirrorMux)
	t.Cleanup(mirrorSrv.Close)

	mirrorHost := strings.TrimPrefix(mirrorSrv.URL, "http://")
	creds := svcauth.StaticCredentialsSource(map[svchost.Hostname]svcauth.HostCredentials{
		mustHostname(mirrorHost): svcauth.HostCredentialsToken(token),
	})

	src, err := NewMirrorSource(mirrorSrv.URL+"/providers/", creds, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	_, _, err = src.AvailableVersions(context.Background(), addr)
	require.NoError(t, err)

	got := redirectedAuth.Load()
	if got != nil {
		require.Empty(t, got.(string), "Authorization header must not be forwarded to a different host on redirect")
	}
}

func TestMirrorSource_ForDisplay(t *testing.T) {
	src, err := NewMirrorSource("https://mirror.example.com/providers/", nil, nil)
	require.NoError(t, err)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	display := src.ForDisplay(addr)
	require.Contains(t, display, "mirror.example.com")
}

func TestMirrorSource_CustomHTTPClient(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/providers/registry.terraform.io/hashicorp/random/index.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":{"3.5.1":{}}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	custom := retryablehttp.NewClient()
	custom.RetryMax = 7
	custom.Logger = nil
	require.Nil(t, custom.HTTPClient.CheckRedirect)

	src, err := NewMirrorSource(srv.URL+"/providers/", nil, custom)
	require.NoError(t, err)

	// Caller-provided client must not be mutated (CheckRedirect stays nil).
	require.Nil(t, custom.HTTPClient.CheckRedirect)

	addr := addrs.Provider{
		Hostname:  mustHostname("registry.terraform.io"),
		Namespace: "hashicorp",
		Type:      "random",
	}
	vers, _, err := src.AvailableVersions(context.Background(), addr)
	require.NoError(t, err)
	require.True(t, vers.Set().Has(MustParseVersion("3.5.1")))
}
