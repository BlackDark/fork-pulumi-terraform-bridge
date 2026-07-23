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
	"os"
	"strings"

	"github.com/opentofu/svchost"
	"github.com/opentofu/svchost/svcauth"
)

// TFTokenCredentialsFromEnv returns a CredentialsSource that resolves
// TF_TOKEN_<host> environment variables using Terraform-compatible encoding:
//
//   - The host is lowercased (svchost.Hostname is already comparison-form).
//   - Periods (.) are replaced with underscores (_).
//   - Hyphens (-) are replaced with double underscores (__).
//   - Colons (:) from non-default ports are replaced with underscores (_).
//
// Example: my-host.example.com   → TF_TOKEN_my__host_example_com
// Example: mirror.example.com:8443 → TF_TOKEN_mirror_example_com_8443
func TFTokenCredentialsFromEnv() svcauth.CredentialsSource {
	return &tfTokenCredentials{}
}

type tfTokenCredentials struct{}

func (c *tfTokenCredentials) ForHost(_ context.Context, host svchost.Hostname) (svcauth.HostCredentials, error) {
	envVar := hostToEnvVar(string(host))
	token := os.Getenv(envVar)
	if token == "" {
		return nil, nil
	}
	return svcauth.HostCredentialsToken(token), nil
}

// hostToEnvVar converts a normalized hostname (possibly with :port) into
// the TF_TOKEN_<encoded> environment variable name.
func hostToEnvVar(host string) string {
	// Order matters: replace hyphens before periods so that the period
	// replacement doesn't collide with the double-underscore encoding.
	s := strings.ReplaceAll(host, "-", "__")
	s = strings.ReplaceAll(s, ".", "_")
	s = strings.ReplaceAll(s, ":", "_")
	return "TF_TOKEN_" + s
}
