// Copyright 2016-2024, Pulumi Corporation.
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

package run

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	plugin "github.com/hashicorp/go-plugin"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	disco "github.com/opentofu/svchost/disco"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pulumi/pulumi-terraform-bridge/v3/pkg/vendored/opentofu/addrs"
	"github.com/pulumi/pulumi-terraform-bridge/v3/pkg/vendored/opentofu/getproviders"
)

func TestRetryOnTextFileBusy_NonRetryableErrorReturnsImmediately(t *testing.T) {
	t.Parallel()

	other := errors.New("permission denied")
	var calls int
	start := func() (*plugin.Client, plugin.ClientProtocol, error) {
		calls++
		return nil, nil, other
	}
	noBackoff := func(int) time.Duration { return 0 }

	_, _, err := retryOnTextFileBusy(context.Background(), "p/q", start, noBackoff)
	require.ErrorIs(t, err, other)
	assert.Equal(t, 1, calls, "non-ETXTBSY errors must not retry")
}

func TestRetryOnTextFileBusy_BackoffIsCalledBeforeRetries(t *testing.T) {
	t.Parallel()

	var (
		calls        int
		backoffCalls []int
		busy         = errors.New("text file busy")
	)
	recordBackoff := func(attempt int) time.Duration {
		backoffCalls = append(backoffCalls, attempt)
		return 0
	}
	start := func() (*plugin.Client, plugin.ClientProtocol, error) {
		calls++
		if calls < 2 {
			return nil, nil, busy
		}
		return nil, nil, nil
	}

	_, _, err := retryOnTextFileBusy(context.Background(), "p/q", start, recordBackoff)
	require.NoError(t, err)
	// First attempt has no backoff; second attempt is preceded by one backoff call with attempt=1.
	assert.Equal(t, []int{1}, backoffCalls)
}

func Integration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skipf("Skipping integration test during -short")
	}
}

// The use of t.Setenv makes it necessary to disable t.Parallel() and skip the paralleltest linter rule.
func TestSelectProviderSource_MirrorVsRegistry(t *testing.T) { //nolint:paralleltest
	// OVERRIDES set → *MirrorSource; unset → *RegistrySource
	t.Run("overrides_set_returns_mirror", func(t *testing.T) {
		t.Setenv("PULUMI_TF_NETWORK_MIRROR_OVERRIDES", "*=https://mirror.example.com/providers/")

		addr := addrs.Provider{
			Hostname:  "registry.terraform.io",
			Namespace: "hashicorp",
			Type:      "random",
		}
		src, err := selectProviderSource(context.Background(), addr, "", disco.New())
		require.NoError(t, err)

		ms, ok := src.(*getproviders.MirrorSource)
		require.True(t, ok, "expected *MirrorSource, got %T", src)
		assert.Contains(t, ms.ForDisplay(addr), "mirror.example.com")
	})

	t.Run("overrides_unset_returns_registry", func(t *testing.T) {
		t.Setenv("PULUMI_TF_NETWORK_MIRROR_OVERRIDES", "")

		addr := addrs.Provider{
			Hostname:  "registry.terraform.io",
			Namespace: "hashicorp",
			Type:      "random",
		}
		src, err := selectProviderSource(context.Background(), addr, "", disco.New())
		require.NoError(t, err)

		_, ok := src.(*getproviders.RegistrySource)
		require.True(t, ok, "expected *RegistrySource, got %T", src)
	})
}

func TestSelectProviderSource_EmptyMirrorURLUsesOverrides(t *testing.T) { //nolint:paralleltest
	// mirrorURL="" + OVERRIDES match → Mirror at override URL
	t.Setenv("PULUMI_TF_NETWORK_MIRROR_OVERRIDES",
		"registry.terraform.io/hashicorp/*=https://internal.example.com/tf/")

	addr := addrs.Provider{
		Hostname:  "registry.terraform.io",
		Namespace: "hashicorp",
		Type:      "aws",
	}
	src, err := selectProviderSource(context.Background(), addr, "", disco.New())
	require.NoError(t, err)

	ms, ok := src.(*getproviders.MirrorSource)
	require.True(t, ok, "expected *MirrorSource, got %T", src)
	assert.Contains(t, ms.ForDisplay(addr), "internal.example.com")
}

func TestSelectProviderSource_MalformedOverridesError(t *testing.T) { //nolint:paralleltest
	// bad env → error (not silent fallback to registry)
	t.Setenv("PULUMI_TF_NETWORK_MIRROR_OVERRIDES", "=https://bad.example.com/")

	addr := addrs.Provider{
		Hostname:  "registry.terraform.io",
		Namespace: "hashicorp",
		Type:      "random",
	}
	_, err := selectProviderSource(context.Background(), addr, "", disco.New())
	require.Error(t, err, "malformed overrides must return error, not fall through to registry")
}

func TestSelectProviderSource_DenyReturnsRegistry(t *testing.T) { //nolint:paralleltest
	t.Setenv("PULUMI_TF_NETWORK_MIRROR_OVERRIDES",
		"!registry.terraform.io/hashicorp/*,*=https://mirror.example.com/providers/")

	addr := addrs.Provider{
		Hostname:  "registry.terraform.io",
		Namespace: "hashicorp",
		Type:      "random",
	}
	src, err := selectProviderSource(context.Background(), addr, "", disco.New())
	require.NoError(t, err)
	_, ok := src.(*getproviders.RegistrySource)
	require.True(t, ok, "deny match must force registry/direct, got %T", src)
}

func TestSelectProviderSource_ExplicitMirrorURLBeatsDeny(t *testing.T) { //nolint:paralleltest
	// Phase 2 seam: non-empty mirrorURL wins over OVERRIDES deny.
	t.Setenv("PULUMI_TF_NETWORK_MIRROR_OVERRIDES",
		"!registry.terraform.io/hashicorp/*,*=https://mirror.example.com/providers/")

	addr := addrs.Provider{
		Hostname:  "registry.terraform.io",
		Namespace: "hashicorp",
		Type:      "random",
	}
	src, err := selectProviderSource(context.Background(), addr,
		"https://flag-mirror.example.com/providers/", disco.New())
	require.NoError(t, err)
	ms, ok := src.(*getproviders.MirrorSource)
	require.True(t, ok, "expected *MirrorSource, got %T", src)
	assert.Contains(t, ms.ForDisplay(addr), "flag-mirror.example.com")
}

func TestLoadProvider(t *testing.T) { //nolint:paralleltest
	if runtime.GOOS != "windows" {
		// Do not cache during the test. This does not seem to work on Windows correctly due to temp dir cleanup
		// issues, therefore when running on Windows beware that the test may over-optimistically pass against
		// a cached result from the previous run.
		t.Setenv(envPluginCache, t.TempDir())
	}

	t.Run("registry", func(t *testing.T) {
		Integration(t)
		ctx := context.Background()

		p, err := NamedProvider(ctx, "hashicorp/tls", "<4.0.5,>4.0.3")
		require.NoError(t, err)

		require.Equal(t, "4.0.4", p.Version())

		resp, err := p.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
		require.NoError(t, err)

		assert.Equal(t, &tfprotov6.Schema{Block: &tfprotov6.SchemaBlock{
			Description:     "Provider configuration",
			DescriptionKind: tfprotov6.StringKindMarkdown,
			Attributes:      []*tfprotov6.SchemaAttribute{},
			BlockTypes: []*tfprotov6.SchemaNestedBlock{{
				TypeName: "proxy",
				Block: &tfprotov6.SchemaBlock{
					Description:     "Proxy used by resources and data sources that connect to external endpoints.",
					DescriptionKind: tfprotov6.StringKindMarkdown,
					Attributes: []*tfprotov6.SchemaAttribute{
						{
							Name: "from_env",
							Type: tftypes.Bool,
							//nolint:lll
							Description:     "When `true` the provider will discover the proxy configuration from environment variables. This is based upon [`http.ProxyFromEnvironment`](https://pkg.go.dev/net/http#ProxyFromEnvironment) and it supports the same environment variables (default: `true`).",
							Optional:        true,
							Computed:        true,
							DescriptionKind: tfprotov6.StringKindMarkdown,
						},
						{
							Name:            "password",
							Type:            tftypes.String,
							Description:     "Password used for Basic authentication against the Proxy.",
							DescriptionKind: tfprotov6.StringKindMarkdown,
							Optional:        true,
							Sensitive:       true,
						},
						{
							Name:            "url",
							Type:            tftypes.String,
							Description:     "URL used to connect to the Proxy. Accepted schemes are: `http`, `https`, `socks5`. ",
							DescriptionKind: tfprotov6.StringKindMarkdown,
							Optional:        true,
						},
						{
							Name:            "username",
							Type:            tftypes.String,
							Description:     "Username (or Token) used for Basic authentication against the Proxy.",
							DescriptionKind: tfprotov6.StringKindMarkdown,
							Optional:        true,
						},
					},
					BlockTypes: []*tfprotov6.SchemaNestedBlock{},
				},
				Nesting:  tfprotov6.SchemaNestedBlockNestingModeList,
				MaxItems: 1,
			}},
		}}, resp.Provider)
	})
}
