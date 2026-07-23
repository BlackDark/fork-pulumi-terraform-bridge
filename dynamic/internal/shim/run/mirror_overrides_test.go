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
	"testing"

	"github.com/opentofu/svchost"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pulumi/pulumi-terraform-bridge/v3/pkg/vendored/opentofu/addrs"
)

func testProvider(host, ns, typ string) addrs.Provider {
	return addrs.Provider{
		Hostname:  svchost.Hostname(host),
		Namespace: ns,
		Type:      typ,
	}
}

var (
	tfRandom  = testProvider("registry.terraform.io", "hashicorp", "random")
	otRandom  = testProvider("registry.opentofu.org", "hashicorp", "random")
	tfKubectl = testProvider("registry.terraform.io", "alekc", "kubectl")
	artPkg    = testProvider("art.example", "myorg", "pkg")
)

func TestResolveMirrorOverrides(t *testing.T) {
	tests := []struct {
		name       string
		env        string
		addr       addrs.Provider
		wantURL    string
		wantMirror bool
	}{
		{
			name:       "catch-all",
			env:        "*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "host",
			env:        "registry.terraform.io=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "host miss",
			env:        "registry.terraform.io=https://m.example/p/",
			addr:       otRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "glob hit",
			env:        "registry.terraform.io/hashicorp/*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "glob miss",
			env:        "registry.terraform.io/hashicorp/*=https://m.example/p/",
			addr:       tfKubectl,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "shorthand",
			env:        "hashicorp/*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "shorthand does NOT match opentofu bare",
			env:        "hashicorp/*=https://m.example/p/",
			addr:       otRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "deny beats star",
			env:        "!registry.terraform.io/hashicorp/*,*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "deny beats star - non-denied passes",
			env:        "!registry.terraform.io/hashicorp/*,*=https://m.example/p/",
			addr:       tfKubectl,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "deny all",
			env:        "!*,*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "deny exact host",
			env:        "!registry.terraform.io,*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "deny exact host - other host passes",
			env:        "!registry.terraform.io,*=https://m.example/p/",
			addr:       artPkg,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "first wins",
			env:        "registry.terraform.io=https://A/,registry.terraform.io=https://B/",
			addr:       tfRandom,
			wantURL:    "https://A/",
			wantMirror: true,
		},
		{
			name:       "empty env",
			env:        "",
			addr:       tfRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "whitespace env",
			env:        "   ",
			addr:       tfRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "same-host catch-all still mirrors",
			env:        "*=https://art.example/p/",
			addr:       artPkg,
			wantURL:    "https://art.example/p/",
			wantMirror: true,
		},
		{
			name:       "opentofu override",
			env:        "registry.opentofu.org/*/*=https://m.example/p/",
			addr:       otRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "shorthand star-star",
			env:        "*/*=https://m.example/p/",
			addr:       tfRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "shorthand star-star does not match opentofu",
			env:        "*/*=https://m.example/p/",
			addr:       otRandom,
			wantURL:    "",
			wantMirror: false,
		},
		{
			name:       "trailing slash normalized",
			env:        "*=https://m.example/p",
			addr:       tfRandom,
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
		{
			name:       "shorthand expands to registry.terraform.io",
			env:        "hashicorp/*=https://m.example/p/",
			addr:       testProvider("registry.terraform.io", "hashicorp", "aws"),
			wantURL:    "https://m.example/p/",
			wantMirror: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ov, err := ParseMirrorOverrides(tt.env)
			require.NoError(t, err)
			gotURL, gotMirror := ov.Resolve(tt.addr)
			assert.Equal(t, tt.wantMirror, gotMirror, "useMirror")
			assert.Equal(t, tt.wantURL, gotURL, "mirrorURL")
		})
	}
}

func TestParseMirrorOverrides(t *testing.T) {
	tests := []struct {
		name    string
		env     string
		wantErr string
	}{
		{
			name:    "missing key",
			env:     "=https://x.example/",
			wantErr: "empty pattern",
		},
		{
			name:    "missing URL for positive",
			env:     "foo=",
			wantErr: "empty mirror URL",
		},
		{
			name:    "RE2-looking key caret",
			env:     "^registry=https://x.example/",
			wantErr: "regex",
		},
		{
			name:    "RE2-looking key group",
			env:     "(?i)registry=https://x.example/",
			wantErr: "regex",
		},
		{
			name:    "comma in URL",
			env:     "host=https://x.com/a,b/",
			wantErr: "expected 'pattern=url'", // comma splits → second fragment "b/" has no "="
		},
		{
			name:    "invalid scheme",
			env:     "*=ftp://mirror.example/p/",
			wantErr: "scheme",
		},
		{
			name:    "http scheme accepted",
			env:     "*=http://mirror.example/p/",
			wantErr: "",
		},
		{
			name:    "valid catch-all",
			env:     "*=https://m.example/p/",
			wantErr: "",
		},
		{
			name:    "valid deny",
			env:     "!registry.terraform.io",
			wantErr: "",
		},
		{
			name:    "deny with empty pattern",
			env:     "!",
			wantErr: "empty pattern",
		},
		{
			name:    "2-segment with hostname is malformed",
			env:     "registry.terraform.io/*=https://m.example/p/",
			wantErr: "malformed",
		},
		{
			name:    "4-segment pattern rejected",
			env:     "a/b/c/d=https://m.example/p/",
			wantErr: "got 4",
		},
		{
			name:    "5-segment pattern rejected",
			env:     "a/b/c/d/e=https://m.example/p/",
			wantErr: "got 5",
		},
		{
			name:    "2-segment hostname in deny",
			env:     "!registry.terraform.io/*",
			wantErr: "malformed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseMirrorOverrides(tt.env)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
