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

package run

import (
	"context"
	"net/http"
	"testing"

	"github.com/opentofu/svchost"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTFTokenCredentials(t *testing.T) {
	t.Setenv("TF_TOKEN_mirror_example_com", "s3cr3t")

	creds := TFTokenCredentialsFromEnv()
	require.NotNil(t, creds)

	host, err := svchost.ForComparison("mirror.example.com")
	require.NoError(t, err)

	hc, err := creds.ForHost(context.Background(), host)
	require.NoError(t, err)
	require.NotNil(t, hc)

	req, _ := http.NewRequest("GET", "https://mirror.example.com/v1/index.json", nil)
	hc.PrepareRequest(req)
	assert.Equal(t, "Bearer s3cr3t", req.Header.Get("Authorization"))
}

func TestTFTokenCredentials_DashEncoding(t *testing.T) {
	// my-host.example.com → TF_TOKEN_my__host_example_com
	t.Setenv("TF_TOKEN_my__host_example_com", "dash-token")

	creds := TFTokenCredentialsFromEnv()
	require.NotNil(t, creds)

	host, err := svchost.ForComparison("my-host.example.com")
	require.NoError(t, err)

	hc, err := creds.ForHost(context.Background(), host)
	require.NoError(t, err)
	require.NotNil(t, hc)

	req, _ := http.NewRequest("GET", "https://my-host.example.com/index.json", nil)
	hc.PrepareRequest(req)
	assert.Equal(t, "Bearer dash-token", req.Header.Get("Authorization"))
}

func TestTFTokenCredentials_NoToken(t *testing.T) {
	// No TF_TOKEN_* set for this host.
	creds := TFTokenCredentialsFromEnv()
	require.NotNil(t, creds, "factory must return a non-nil CredentialsSource even without tokens")

	host, err := svchost.ForComparison("no-token.example.com")
	require.NoError(t, err)

	hc, err := creds.ForHost(context.Background(), host)
	require.NoError(t, err)
	assert.Nil(t, hc, "ForHost must return nil credentials when no matching TF_TOKEN_* is set")
}

func TestTFTokenCredentials_PortInHost(t *testing.T) {
	// host:8443 → TF_TOKEN_mirror_example_com_8443
	// svchost.ForComparison strips default :443 but keeps non-default ports.
	t.Setenv("TF_TOKEN_mirror_example_com_8443", "port-token")

	creds := TFTokenCredentialsFromEnv()
	require.NotNil(t, creds)

	host, err := svchost.ForComparison("mirror.example.com:8443")
	require.NoError(t, err)

	hc, err := creds.ForHost(context.Background(), host)
	require.NoError(t, err)
	require.NotNil(t, hc, "expected credentials for host with non-default port")

	req, _ := http.NewRequest("GET", "https://mirror.example.com:8443/index.json", nil)
	hc.PrepareRequest(req)
	assert.Equal(t, "Bearer port-token", req.Header.Get("Authorization"))
}
