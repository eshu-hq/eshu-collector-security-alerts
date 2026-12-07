// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
)

// This file pins both sides of the org-window truncation gate (fanout.go):
// allowlist targets name their universe up front so a truncated window
// keeps them complete, while allowlist-free discovery from a truncated
// window stays partial with the window reason on facts as well as in the
// warning count.

// allowlistOrgTarget names the whole fan-out universe up front: two
// repositories of the target organization, with no enumerate flag.
func allowlistOrgTarget() TargetConfig {
	return TargetConfig{
		Provider:     ProviderGitHubDependabot,
		Scope:        TargetScopeOrganization,
		ScopeID:      "security-alert:github:example-org",
		Organization: "example-org",
		Token:        "token-value",
		AllowedRepositories: []string{
			"example-org/repo-a",
			"example-org/repo-b",
		},
		MaxPages: 1,
	}
}

// TestAllowlistOrgTruncatedWindowStaysComplete pins the allowlist side of
// the org-window truncation gate (fanout.go): an allowlist target names its
// whole universe up front, so a truncated org window cannot hide
// repositories and the claim stays complete with no warnings when every
// allowlisted read completes. It fails if the EnumerateOrgRepositories
// conjunct is dropped from the gate.
func TestAllowlistOrgTruncatedWindowStaysComplete(t *testing.T) {
	t.Parallel()

	org := GitHubDependabotAlertResult{
		Alerts: []GitHubDependabotAlert{
			enumerateFixtureAlert("example-org/repo-a", 1),
			enumerateFixtureAlert("example-org/repo-b", 2),
		},
		PagesFetched: 1,
		Truncated:    true,
		ObservedAt:   time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC),
	}
	stub := &orgEnumerateStubClient{
		org: org,
		repos: map[string]GitHubDependabotAlertResult{
			"example-org/repo-a": {Alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
			"example-org/repo-b": {Alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-b", 2)}},
		},
	}
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{allowlistOrgTarget()},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return stub, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v, want nil for allowlist org mode", err)
	}
	result, err := source.Collect(context.Background(), collectOrgTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v, want nil", err)
	}
	if result.State != collector.ResultComplete {
		t.Errorf("State = %q, want complete when the allowlist universe reads complete despite a truncated window", result.State)
	}
	if len(result.Statuses) != 1 || result.Statuses[0].Partial || result.Statuses[0].WarningCount != 0 {
		t.Errorf("Statuses = %+v, want one non-partial status with WarningCount 0", result.Statuses)
	}
	if len(result.Facts) != 2 {
		t.Errorf("len(Facts) = %d, want 2 (one per allowlisted repository)", len(result.Facts))
	}
	// The allowlist universe reads complete, so its facts carry no
	// incomplete reasons at all — in particular no org_window_truncated.
	// This fails if the gate stamps the window reason on allowlist facts.
	assertFactReasons(t, result.Facts, 1, nil)
	assertFactReasons(t, result.Facts, 2, nil)
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v, want nil", err)
	}
}

// truncatedRepositoryStubClient serves one truncated per-repository read:
// the page-limit reason applies, but no org-window reason ever does,
// because a repository scope has no discovery window.
type truncatedRepositoryStubClient struct {
	alerts []GitHubDependabotAlert
}

func (s truncatedRepositoryStubClient) ListRepositoryAlertsPages(
	_ context.Context,
	_ string,
	_ int,
) (GitHubDependabotAlertResult, error) {
	return GitHubDependabotAlertResult{
		Alerts:       s.alerts,
		PagesFetched: 1,
		Truncated:    true,
		ObservedAt:   time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC),
	}, nil
}

func (s truncatedRepositoryStubClient) ListOrganizationAlertsPages(
	_ context.Context,
	_ string,
	_ int,
) (GitHubDependabotAlertResult, error) {
	return GitHubDependabotAlertResult{}, GitHubDependabotError{Message: "not implemented"}
}

// TestRepositoryTruncatedReadCarriesNoWindowReason pins the other side of
// the allowlist fact-annotation claim: a truncated repository-scope read
// reports the page-limit reason on its facts, never org_window_truncated,
// because nothing was discovered through a window.
func TestRepositoryTruncatedReadCarriesNoWindowReason(t *testing.T) {
	t.Parallel()

	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets: []TargetConfig{{
			Provider:            ProviderGitHubDependabot,
			Scope:               TargetScopeRepository,
			ScopeID:             "security-alert:github:example-org/example-repo",
			Repository:          "example-org/example-repo",
			Token:               "token-value",
			AllowedRepositories: []string{"example-org/example-repo"},
			MaxPages:            1,
		}},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return truncatedRepositoryStubClient{
				alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/example-repo", 3)},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v, want nil for repository scope", err)
	}
	result, err := source.Collect(context.Background(), collectTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v, want nil", err)
	}
	if result.State != collector.ResultPartial {
		t.Errorf("State = %q, want partial when the repository read was truncated", result.State)
	}
	if len(result.Statuses) != 1 || result.Statuses[0].WarningCount != 1 {
		t.Errorf("Statuses = %+v, want one warning status with WarningCount 1 (page limit only)", result.Statuses)
	}
	// The truncated read keeps its page-limit reason, and the org-window
	// reason — which only a truncated allowlist-free discovery window can
	// set — stays absent from the same facts.
	assertFactReasons(t, result.Facts, 3, []string{collectionOpenPageLimitReachedReason})
	for _, fact := range result.Facts {
		if reasons, _ := fact.Payload["collection_incomplete_reasons"].([]string); slices.Contains(reasons, orgWindowTruncatedReason) {
			t.Errorf("fact reasons = %v, want no %q on a repository-scope read", reasons, orgWindowTruncatedReason)
		}
	}
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult(partial) error = %v, want nil", err)
	}
}

// TestEnumerateOrgTruncatedWindowReportsWindowReason pins the collection
// warning for a truncated discovery window: with every discovered
// repository read complete, the claim is still partial and the warning
// count covers both the org-window page limit and the census gap it
// leaves (undiscovered repositories), not just read outcomes.
func TestEnumerateOrgTruncatedWindowReportsWindowReason(t *testing.T) {
	t.Parallel()

	org := GitHubDependabotAlertResult{
		Alerts: []GitHubDependabotAlert{
			enumerateFixtureAlert("example-org/repo-a", 1),
		},
		PagesFetched: 1,
		Truncated:    true,
		ObservedAt:   time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC),
	}
	stub := &orgEnumerateStubClient{
		org: org,
		repos: map[string]GitHubDependabotAlertResult{
			"example-org/repo-a": {Alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
		},
	}
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{enumerateOrgTarget()},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return stub, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v, want nil", err)
	}
	result, err := source.Collect(context.Background(), collectOrgTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v, want nil", err)
	}
	if result.State != collector.ResultPartial {
		t.Errorf("State = %q, want partial when the org discovery window was truncated", result.State)
	}
	// Two distinct reasons: provider_open_alert_page_limit_reached for the
	// truncated org read itself, and the org-window census-gap reason for
	// the repositories the truncated window could never discover.
	if len(result.Statuses) != 1 || result.Statuses[0].WarningCount != 2 {
		t.Errorf("Statuses = %+v, want one warning status with WarningCount 2 (page limit + census gap)", result.Statuses)
	}
	// The census gap is host-visible on facts, not only in the warning
	// count: the fact carries org_window_truncated in its incomplete
	// reasons alongside its repository identity.
	assertFactReasons(t, result.Facts, 1, []string{orgWindowTruncatedReason})
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult(partial) error = %v, want nil", err)
	}
}
