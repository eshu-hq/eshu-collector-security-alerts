// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"
)

// TestParseSettingsMapsOrgEnumerateKeys proves the activation surface for
// allowlist-free org collection: the new keys parse through to the target
// instead of tripping the unknown-key rejection.
func TestParseSettingsMapsOrgEnumerateKeys(t *testing.T) {
	t.Parallel()

	target := validTarget()
	target["scope"] = "org"
	target["scope_id"] = "security-alert:github:example-org"
	target["organization"] = "example-org"
	target["repository"] = ""
	target["allowed_repositories"] = []any{}
	target["enumerate_organization_repositories"] = true
	target["max_fanout_repositories"] = float64(250)
	parsed, err := parseSettings(map[string]any{
		"targets": []any{target},
	}, func(key string) string { return map[string]string{"GITHUB_TOKEN": "token-value"}[key] },
		"security-alert:github:example-org")
	if err != nil {
		t.Fatalf("parseSettings() error = %v", err)
	}
	if len(parsed.targets) != 1 {
		t.Fatalf("targets = %d, want 1", len(parsed.targets))
	}
	got := parsed.targets[0]
	if !got.EnumerateOrgRepositories {
		t.Error("EnumerateOrgRepositories = false, want true from enumerate_organization_repositories")
	}
	if got.MaxFanoutRepositories != 250 {
		t.Errorf("MaxFanoutRepositories = %d, want 250 from max_fanout_repositories", got.MaxFanoutRepositories)
	}
}
