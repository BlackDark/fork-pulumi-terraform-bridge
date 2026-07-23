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
	"fmt"
	"net/url"
	"strings"

	"github.com/pulumi/pulumi-terraform-bridge/v3/pkg/vendored/opentofu/addrs"
)

// tfShorthandHost is the hostname prepended to shorthand patterns like
// "hashicorp/*" or "*/*" to produce "registry.terraform.io/hashicorp/*".
const tfShorthandHost = "registry.terraform.io"

// overrideRule is a single parsed entry from the PULUMI_TF_NETWORK_MIRROR_OVERRIDES
// environment variable.
type overrideRule struct {
	deny bool

	// segments is the pattern split on "/". A segment of "*" matches any
	// single path component. Length 1 = host-only match; length 3 =
	// host/namespace/type.
	segments []string

	// mirrorURL is the base URL for positive (non-deny) rules. Empty for denies.
	mirrorURL string
}

// MirrorOverrides holds the parsed, ordered deny and positive rules from
// PULUMI_TF_NETWORK_MIRROR_OVERRIDES.
type MirrorOverrides struct {
	denies    []overrideRule
	positives []overrideRule
}

// ParseMirrorOverrides parses the value of PULUMI_TF_NETWORK_MIRROR_OVERRIDES.
//
// Grammar (comma-separated entries, trimmed):
//
//	entry     = deny | positive
//	deny      = "!" pattern
//	positive  = pattern "=" mirrorURL
//	pattern   = "*" | hostname | hostname "/" namespace "/" type
//	           (where any segment can be "*")
//	shorthand = ns "/" type  → "registry.terraform.io/" ns "/" type
//	           | ns "/" "*"  → "registry.terraform.io/" ns "/" "*"
//	           | "*" "/" "*" → "registry.terraform.io/" "*" "/" "*"
//
// "*" in a segment matches exactly one path component.
func ParseMirrorOverrides(s string) (MirrorOverrides, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return MirrorOverrides{}, nil
	}

	var ov MirrorOverrides
	for _, raw := range strings.Split(s, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}

		if strings.HasPrefix(entry, "!") {
			pattern := strings.TrimSpace(entry[1:])
			if pattern == "" {
				return MirrorOverrides{}, fmt.Errorf("invalid override %q: empty pattern after '!'", entry)
			}
			if err := rejectRegex(pattern); err != nil {
				return MirrorOverrides{}, err
			}
			rawSegs := strings.Split(pattern, "/")
			if err := validateSegments(pattern, rawSegs); err != nil {
				return MirrorOverrides{}, err
			}
			segs := expandShorthand(rawSegs)
			ov.denies = append(ov.denies, overrideRule{deny: true, segments: segs})
			continue
		}

		eqIdx := strings.Index(entry, "=")
		if eqIdx < 0 {
			return MirrorOverrides{}, fmt.Errorf("invalid override %q: expected 'pattern=url' or '!pattern'", entry)
		}
		pattern := strings.TrimSpace(entry[:eqIdx])
		mirrorURL := strings.TrimSpace(entry[eqIdx+1:])

		if pattern == "" {
			return MirrorOverrides{}, fmt.Errorf("invalid override %q: empty pattern", entry)
		}
		if mirrorURL == "" {
			return MirrorOverrides{}, fmt.Errorf("invalid override %q: empty mirror URL", entry)
		}
		if err := rejectRegex(pattern); err != nil {
			return MirrorOverrides{}, err
		}
		if err := validateMirrorURL(mirrorURL); err != nil {
			return MirrorOverrides{}, fmt.Errorf("invalid override %q: %w", entry, err)
		}

		if !strings.HasSuffix(mirrorURL, "/") {
			mirrorURL += "/"
		}

		rawSegs := strings.Split(pattern, "/")
		if err := validateSegments(pattern, rawSegs); err != nil {
			return MirrorOverrides{}, err
		}
		segs := expandShorthand(rawSegs)
		ov.positives = append(ov.positives, overrideRule{segments: segs, mirrorURL: mirrorURL})
	}
	return ov, nil
}

// Resolve checks whether the given provider should be fetched from a network
// mirror. Deny rules are evaluated first; if any deny matches, (""", false) is
// returned. Otherwise, the first matching positive rule wins.
func (o MirrorOverrides) Resolve(provider addrs.Provider) (mirrorURL string, useMirror bool) {
	addr := providerPath(provider)

	for _, d := range o.denies {
		if matchSegments(d.segments, addr) {
			return "", false
		}
	}
	for _, p := range o.positives {
		if matchSegments(p.segments, addr) {
			return p.mirrorURL, true
		}
	}
	return "", false
}

// providerPath returns "hostname/namespace/type" for matching.
func providerPath(p addrs.Provider) []string {
	return []string{string(p.Hostname), p.Namespace, p.Type}
}

// matchSegments matches a pattern (1 or 3 segments) against an address (always 3 segments).
//
// Length 1: host-only or catch-all "*" — matches against the first segment only.
// Length 3: host/namespace/type — each segment matched individually.
func matchSegments(pattern, addr []string) bool {
	if len(pattern) == 1 {
		// Host-only or catch-all "*".
		return segMatch(pattern[0], addr[0])
	}
	if len(pattern) != 3 || len(addr) != 3 {
		return false
	}
	for i := range pattern {
		if !segMatch(pattern[i], addr[i]) {
			return false
		}
	}
	return true
}

// segMatch matches a single pattern segment against a value. "*" matches any
// non-empty value.
func segMatch(pat, val string) bool {
	if pat == "*" {
		return val != ""
	}
	return strings.EqualFold(pat, val)
}

// expandShorthand converts 2-segment shorthands like ["hashicorp","*"] into
// ["registry.terraform.io","hashicorp","*"]. Only expands when the first
// segment does NOT contain a dot (hostnames have dots) or is "*".
// Segments of length 1 or 3 are returned as-is.
func expandShorthand(segs []string) []string {
	if len(segs) == 2 && (segs[0] == "*" || !strings.Contains(segs[0], ".")) {
		return []string{tfShorthandHost, segs[0], segs[1]}
	}
	return segs
}

// validateSegments checks that a parsed pattern has a valid segment count:
// 1 (host-only or "*"), 3 (host/ns/type glob), or 2 (valid shorthand only).
// Returns an error for malformed patterns (2-segment with hostname, or 4+).
func validateSegments(pattern string, segs []string) error {
	switch len(segs) {
	case 1, 3:
		return nil
	case 2:
		// 2-segment is valid only as shorthand: first must be "*" or not contain a dot.
		if segs[0] == "*" || !strings.Contains(segs[0], ".") {
			return nil
		}
		return fmt.Errorf(
			"invalid pattern %q: 2-segment patterns with a hostname are malformed; "+
				"use host, host/ns/*, or shorthand ns/*", pattern)
	default:
		return fmt.Errorf(
			"invalid pattern %q: expected 1 segment (host), 2 segments (shorthand ns/*), "+
				"or 3 segments (host/ns/type); got %d", pattern, len(segs))
	}
}

// rejectRegex returns an error if the pattern looks like a Go/RE2 regex.
func rejectRegex(pattern string) error {
	if strings.HasPrefix(pattern, "^") || strings.Contains(pattern, "(?") {
		return fmt.Errorf("invalid pattern %q: looks like a regex; use Terraform-style globs (e.g. 'hashicorp/*')", pattern)
	}
	return nil
}

// validateMirrorURL checks that the URL has an http or https scheme.
func validateMirrorURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	switch u.Scheme {
	case "http", "https":
		return nil
	default:
		return fmt.Errorf("unsupported scheme %q in URL %q: only http and https are allowed", u.Scheme, rawURL)
	}
}
