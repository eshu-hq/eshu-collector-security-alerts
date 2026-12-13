// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
)

// unsupportedEcosystemAlerts returns one valid npm alert next to a GitHub
// Actions alert and a Maven alert whose name lacks group:artifact. Before
// the fix either of the last two aborted the whole claim as invalid
// evidence, dropping the valid alert with it.
func unsupportedEcosystemAlerts() []GitHubDependabotAlert {
	actions := goldenFixtureAlert()
	actions.Number = 43
	actions.Dependency.Package = GitHubDependabotPackage{Ecosystem: "actions", Name: "actions/checkout"}
	maven := goldenFixtureAlert()
	maven.Number = 44
	maven.Dependency.Package = GitHubDependabotPackage{Ecosystem: "maven", Name: "log4j-core"}
	return []GitHubDependabotAlert{goldenFixtureAlert(), actions, maven}
}

func repositorySourceWithAlerts(t *testing.T, alerts []GitHubDependabotAlert) *ClaimedSource {
	t.Helper()
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets: []TargetConfig{{
			Provider:            ProviderGitHubDependabot,
			Scope:               TargetScopeRepository,
			ScopeID:             "security-alert:github:example-org/example-repo",
			Repository:          "example-org/example-repo",
			Token:               "token-value",
			AllowedRepositories: []string{"example-org/example-repo"},
		}},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return stubRepositoryClient{alerts: alerts}, nil
		},
		Now: func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v, want nil", err)
	}
	return source
}

func TestCollectSkipsUnsupportedEcosystemAlertInsteadOfAbortingClaim(t *testing.T) {
	t.Parallel()

	source := repositorySourceWithAlerts(t, unsupportedEcosystemAlerts())
	outcome, err := source.CollectWithWarnings(context.Background(), collectTestClaim())
	if err != nil {
		t.Fatalf("CollectWithWarnings() error = %v, want nil: one unsupported alert must not abort the claim", err)
	}
	result := outcome.Result
	if len(result.Facts) != 1 || result.Facts[0].StableKey != goldenStableKey {
		t.Fatalf("facts = %d, want exactly the supported npm alert", len(result.Facts))
	}
	if result.State != collector.ResultComplete {
		t.Errorf("State = %q, want complete: a deterministic exclusion is not a read gap", result.State)
	}
	if !result.Generation.TrustedDeletion {
		t.Error("TrustedDeletion = false, want true on a complete generation")
	}
	wantWarnings := map[string]int{
		warningUnsupportedPackageEcosystem: 1,
		warningInvalidPackageIdentity:      1,
	}
	if !reflect.DeepEqual(outcome.Warnings, wantWarnings) {
		t.Errorf("Warnings = %v, want %v", outcome.Warnings, wantWarnings)
	}
	var warning *collector.Status
	for i := range result.Statuses {
		if result.Statuses[i].Class == collector.StatusWarning {
			warning = &result.Statuses[i]
		}
	}
	if warning == nil || warning.WarningCount != 2 {
		t.Fatalf("statuses = %+v, want a warning status counting 2 reasons", result.Statuses)
	}
	if result.Statuses[0].Class != collector.StatusComplete || result.Statuses[0].FactCount != 1 {
		t.Errorf("first status = %+v, want complete with fact_count 1", result.Statuses[0])
	}
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v, want nil", err)
	}
}

func TestCollectPlainEntryPointAlsoSkipsUnsupportedEcosystem(t *testing.T) {
	t.Parallel()

	source := repositorySourceWithAlerts(t, unsupportedEcosystemAlerts())
	result, err := source.Collect(context.Background(), collectTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v, want nil", err)
	}
	if len(result.Facts) != 1 {
		t.Fatalf("facts = %d, want 1", len(result.Facts))
	}
}

func TestOrgCollectSkipsUnsupportedEcosystemAlert(t *testing.T) {
	t.Parallel()

	actions := enumerateFixtureAlert("example-org/repo-a", 2)
	actions.Dependency.Package = GitHubDependabotPackage{Ecosystem: "actions", Name: "actions/setup-go"}
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{enumerateOrgTarget()},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1), actions}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	outcome, err := source.CollectWithWarnings(context.Background(), collectOrgTestClaim())
	if err != nil {
		t.Fatalf("CollectWithWarnings() error = %v, want nil", err)
	}
	if len(outcome.Result.Facts) != 1 {
		t.Fatalf("facts = %d, want 1", len(outcome.Result.Facts))
	}
	if outcome.Warnings[warningUnsupportedPackageEcosystem] != 1 {
		t.Errorf("Warnings = %v, want one unsupported_package_ecosystem", outcome.Warnings)
	}
}

// orgWindowStub serves one complete (untruncated) org window.
type orgWindowStub struct {
	alerts []GitHubDependabotAlert
}

func (s orgWindowStub) ListRepositoryAlertsPages(context.Context, string, int) (GitHubDependabotAlertResult, error) {
	return GitHubDependabotAlertResult{}, GitHubDependabotError{Message: "not used"}
}

func (s orgWindowStub) ListOrganizationAlertsPages(context.Context, string, int) (GitHubDependabotAlertResult, error) {
	return GitHubDependabotAlertResult{Alerts: s.alerts, PagesFetched: 1, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)}, nil
}

func TestNewRepositoryAlertFactReportsTypedSkipForUnsupportedPackage(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		pkg    GitHubDependabotPackage
		reason string
	}{
		{name: "actions", pkg: GitHubDependabotPackage{Ecosystem: "actions", Name: "actions/checkout"}, reason: warningUnsupportedPackageEcosystem},
		{name: "maven without group", pkg: GitHubDependabotPackage{Ecosystem: "maven", Name: "log4j-core"}, reason: warningInvalidPackageIdentity},
	} {
		alert := goldenFixtureAlert()
		alert.Dependency.Package = tc.pkg
		_, err := NewRepositoryAlertFact(goldenFixtureContext(), alert)
		if err == nil {
			t.Fatalf("%s: NewRepositoryAlertFact() = nil, want typed skip", tc.name)
		}
		if got := skippedAlertReason(err); got != tc.reason {
			t.Errorf("%s: skippedAlertReason = %q, want %q", tc.name, got, tc.reason)
		}
	}
	if got := skippedAlertReason(context.Canceled); got != "" {
		t.Errorf("skippedAlertReason(non-skip) = %q, want empty", got)
	}
}

// TestIncompleteReasonsReportsEveryExtraReason pins the dropped-reason fix:
// an extra reason (a fan-out outcome, the org-window annotation) is always
// reported and always makes coverage incomplete, even when the repository's
// own read did not hit its page bound.
func TestIncompleteReasonsReportsEveryExtraReason(t *testing.T) {
	t.Parallel()

	coverage := repositoryAlertCollectionCoverage{
		pagesFetched: 1,
		extraReasons: []string{"org_repository_read_failed", orgWindowTruncatedReason, "org_repository_read_failed"},
	}
	want := []string{"org_repository_read_failed", orgWindowTruncatedReason}
	if got := coverage.incompleteReasons(); !reflect.DeepEqual(got, want) {
		t.Fatalf("incompleteReasons() = %v, want %v", got, want)
	}
	payload := map[string]any{}
	annotateRepositoryAlertCollectionCoverage(payload, coverage, "open")
	if payload["collection_coverage_state"] != collectionCoverageIncomplete {
		t.Errorf("coverage state = %v, want incomplete", payload["collection_coverage_state"])
	}
	if payload["collection_truncated"] != true {
		t.Errorf("collection_truncated = %v, want true", payload["collection_truncated"])
	}
	if payload["source_freshness"] != securityAlertSourceFreshnessPartial {
		t.Errorf("source_freshness = %v, want partial", payload["source_freshness"])
	}
	if !reflect.DeepEqual(payload["collection_incomplete_reasons"], want) {
		t.Errorf("collection_incomplete_reasons = %v, want %v", payload["collection_incomplete_reasons"], want)
	}

	truncated := repositoryAlertCollectionCoverage{truncated: true, extraReasons: []string{"org_repository_fanout_cap_reached"}}
	wantTruncated := []string{collectionOpenPageLimitReachedReason, "org_repository_fanout_cap_reached"}
	if got := truncated.incompleteReasons(); !reflect.DeepEqual(got, wantTruncated) {
		t.Errorf("incompleteReasons(truncated) = %v, want %v", got, wantTruncated)
	}
	if got := (repositoryAlertCollectionCoverage{pagesFetched: 1}).incompleteReasons(); got != nil {
		t.Errorf("incompleteReasons(complete) = %v, want nil", got)
	}
}

func TestPartialResultDoesNotAttestTrustedDeletion(t *testing.T) {
	t.Parallel()

	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets: []TargetConfig{{
			ScopeID:             "security-alert:github:example-org/example-repo",
			Repository:          "example-org/example-repo",
			Token:               "token-value",
			AllowedRepositories: []string{"example-org/example-repo"},
		}},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return truncatingStubClient{alerts: []GitHubDependabotAlert{goldenFixtureAlert()}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	result, err := source.Collect(context.Background(), collectTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if result.State != collector.ResultPartial {
		t.Fatalf("State = %q, want partial", result.State)
	}
	if result.Generation.TrustedDeletion {
		t.Error("TrustedDeletion = true on a partial generation, want false")
	}
}
