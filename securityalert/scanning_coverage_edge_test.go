// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
)

// TestScanningPartialDoesNotBleedDependabotRecoveredPageLimit is the regression
// test for cross-surface warning isolation: when a Dependabot org read hits
// max_pages in allowlist mode and its per-repo fan-out recovers cleanly, a
// partial scanning surface must NOT re-trigger Dependabot's pre-fanout
// provider_open_alert_page_limit_reached reason in incompleteReasonSet or
// inflate Result.Statuses[0].WarningCount.
func TestScanningPartialDoesNotBleedDependabotRecoveredPageLimit(t *testing.T) {
	t.Parallel()

	target := scanningAllowlistOrgTarget()
	target.AllowedRepositories = []string{"example-org/repo-a", "example-org/repo-b"}
	target.SecretScanningAlerts = false
	target.MaxFanoutRepositories = 1

	depAlert := dependabotAlertFixture("example-org/repo-a", 101)
	stub := &scanningFanoutStub{
		depOrg: GitHubDependabotAlertResult{
			Alerts:       []GitHubDependabotAlert{depAlert},
			PagesFetched: 10,
			Truncated:    true,
			ObservedAt:   time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC),
		},
		depRepo: GitHubDependabotAlertResult{
			Alerts:       []GitHubDependabotAlert{depAlert},
			PagesFetched: 1,
			Truncated:    false,
		},
		codeOrg: GitHubCodeScanningAlertResult{
			Alerts: []GitHubCodeScanningAlert{
				codeScanningFixture("example-org/repo-a", 1),
				codeScanningFixture("example-org/repo-b", 2),
			},
			PagesFetched: 10,
			Truncated:    true,
		},
		codeRepos: map[string]GitHubCodeScanningAlertResult{
			"example-org/repo-a": {
				Alerts:       []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)},
				PagesFetched: 1,
				Truncated:    false,
			},
			"example-org/repo-b": {
				Alerts:       []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-b", 2)},
				PagesFetched: 1,
				Truncated:    false,
			},
		},
	}

	// Raise Dependabot fan-out cleanly by using MaxFanoutRepositories=2 while
	// keeping code scanning per-repo read truncated on repo-a so Dependabot
	// recovers to complete (truncated=false) and Code Scanning stays partial.
	target.MaxFanoutRepositories = 2
	stub.codeRepos["example-org/repo-a"] = GitHubCodeScanningAlertResult{
		Alerts:       []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)},
		PagesFetched: 10,
		Truncated:    true,
	}

	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{target},
		ClientFactory:       func(TargetConfig) (RepositoryAlertClient, error) { return stub, nil },
		Now:                 func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	targetRT, ok := source.targets[target.ScopeID]
	if !ok {
		t.Fatalf("target %q not registered", target.ScopeID)
	}
	collection, err := source.collectTarget(context.Background(), targetRT)
	if err != nil {
		t.Fatalf("collectTarget() error = %v", err)
	}
	if collection.truncated {
		t.Fatalf("collection.truncated = true, want false (Dependabot recovered cleanly via allowlist fan-out)")
	}
	if !collection.anyTruncated() {
		t.Fatalf("collection.anyTruncated() = false, want true (code scanning repo-a truncated)")
	}
	reasons := collection.incompleteReasonSet()
	if slices.Contains(reasons, collectionOpenPageLimitReachedReason) {
		t.Fatalf("incompleteReasonSet() = %v, must not bleed Dependabot's %q", reasons, collectionOpenPageLimitReachedReason)
	}
	if !slices.Equal(reasons, []string{reasonCodeScanningPageLimit}) {
		t.Fatalf("incompleteReasonSet() = %v, want [%s]", reasons, reasonCodeScanningPageLimit)
	}

	outcome := collectWithScanningStub(t, target, stub, collectOrgTestClaim(), time.Time{})
	if outcome.Result.State != collector.ResultPartial {
		t.Fatalf("Result.State = %q, want partial", outcome.Result.State)
	}
	if len(outcome.Result.Statuses) != 1 || outcome.Result.Statuses[0].WarningCount != 1 {
		t.Fatalf("Statuses = %+v, want 1 partial status with WarningCount=1 (code_scanning_page_limit_reached only)", outcome.Result.Statuses)
	}
}

func dependabotAlertFixture(repository string, number int) GitHubDependabotAlert {
	return GitHubDependabotAlert{
		Number:     number,
		State:      "open",
		HTMLURL:    "https://github.com/" + repository + "/security/dependabot/101",
		Repository: fanoutRepositoryObject(repository),
		SecurityAdvisory: GitHubDependabotSecurityAdvisory{
			GHSAID:   "GHSA-test-0001-0001",
			Severity: "high",
		},
		SecurityVulnerability: GitHubDependabotSecurityVulnerability{
			Package: GitHubDependabotPackage{
				Ecosystem: "npm",
				Name:      "lodash",
			},
			VulnerableVersionRange: "< 4.17.21",
		},
		Dependency: GitHubDependabotDependency{
			Package: GitHubDependabotPackage{
				Ecosystem: "npm",
				Name:      "lodash",
			},
			ManifestPath: "package-lock.json",
		},
	}
}

func TestScanningFanoutContextCancelFailsClaim(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		code   bool
		secret bool
	}{
		{"code scanning cancel", true, false},
		{"secret scanning cancel", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			target := scanningAllowlistOrgTarget()
			target.AllowedRepositories = []string{"example-org/repo-a"}
			target.CodeScanningAlerts = tc.code
			target.SecretScanningAlerts = tc.secret

			stub := &scanningFanoutStub{
				depOrg: depCompleteOrg(),
				codeOrg: GitHubCodeScanningAlertResult{
					Alerts:       []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)},
					PagesFetched: 10,
					Truncated:    true,
				},
				secretOrg: GitHubSecretScanningAlertResult{
					Alerts:       []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-a", 1)},
					PagesFetched: 10,
					Truncated:    true,
				},
				codeRepoErrs: map[string]error{"example-org/repo-a": context.Canceled},
				secRepoErrs:  map[string]error{"example-org/repo-a": context.Canceled},
			}

			source, err := NewClaimedSource(SourceConfig{
				CollectorInstanceID: "security-alert-primary",
				Targets:             []TargetConfig{target},
				ClientFactory:       func(TargetConfig) (RepositoryAlertClient, error) { return stub, nil },
				Now:                 func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
			})
			if err != nil {
				t.Fatalf("NewClaimedSource() error = %v", err)
			}
			_, err = source.CollectWithWarnings(ctx, collectOrgTestClaim())
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("CollectWithWarnings() error = %v, want context.Canceled", err)
			}
		})
	}
}

func TestScanningFanoutEmptyRepositorySetFallback(t *testing.T) {
	t.Parallel()

	target := scanningOrgTarget()
	stub := &scanningFanoutStub{
		depOrg: depCompleteOrg(),
		codeOrg: GitHubCodeScanningAlertResult{
			Alerts:       []GitHubCodeScanningAlert{codeScanningFixture("other-org/repo-x", 1)},
			PagesFetched: 10,
			Truncated:    true,
		},
		secretOrg: GitHubSecretScanningAlertResult{
			Alerts:       []GitHubSecretScanningAlert{secretScanningFixture("other-org/repo-x", 2)},
			PagesFetched: 10,
			Truncated:    true,
		},
	}

	outcome := collectWithScanningStub(t, target, stub, collectOrgTestClaim(), time.Time{})
	if len(stub.codeCalls) != 0 || len(stub.secretCalls) != 0 {
		t.Fatalf("expected zero per-repo calls on empty fan-out set, got code=%v secret=%v", stub.codeCalls, stub.secretCalls)
	}
	if outcome.Result.State != collector.ResultPartial {
		t.Fatalf("Result.State = %q, want partial on truncated empty-set fallback", outcome.Result.State)
	}
}

func TestEnumeratingClientRejectsCrossOwnerScanningWindowRepo(t *testing.T) {
	t.Parallel()

	codeWindow, _ := json.Marshal([]GitHubCodeScanningAlert{codeScanningFixture("other-org/evil-repo", 1)})
	secretWindow, _ := json.Marshal([]GitHubSecretScanningAlert{secretScanningFixture("other-org/evil-repo", 2)})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/orgs/example-org/code-scanning/alerts"):
			_, _ = w.Write(codeWindow)
		case strings.HasPrefix(r.URL.Path, "/orgs/example-org/secret-scanning/alerts"):
			_, _ = w.Write(secretWindow)
		default:
			http.Error(w, `{"message":"unexpected request"}`, http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	target := scanningOrgTarget()
	target.APIBaseURL = server.URL
	client, err := defaultClientFactory(target)
	if err != nil {
		t.Fatalf("defaultClientFactory() = %v", err)
	}
	scanningClient := client.(ScanningAlertClient)
	ctx := context.Background()
	if _, err := scanningClient.ListOrganizationCodeScanningAlertsPages(ctx, "example-org", 1); err != nil {
		t.Fatalf("org code = %v", err)
	}
	if _, err := scanningClient.ListOrganizationSecretScanningAlertsPages(ctx, "example-org", 1); err != nil {
		t.Fatalf("org secret = %v", err)
	}
	if _, err := scanningClient.ListRepositoryCodeScanningAlertsPages(ctx, "other-org/evil-repo", 1); err == nil {
		t.Error("cross-owner repo admitted for code scanning, want refusal")
	}
	if _, err := scanningClient.ListRepositorySecretScanningAlertsPages(ctx, "other-org/evil-repo", 1); err == nil {
		t.Error("cross-owner repo admitted for secret scanning, want refusal")
	}
}

func TestScanningFanoutPerRepoTruncatedKeepsFallbackAndStampsPageLimit(t *testing.T) {
	t.Parallel()

	target := scanningAllowlistOrgTarget()
	target.AllowedRepositories = []string{"example-org/repo-a"}
	stub := &scanningFanoutStub{
		depOrg: depCompleteOrg(),
		codeOrg: GitHubCodeScanningAlertResult{
			Alerts: []GitHubCodeScanningAlert{
				codeScanningFixture("example-org/repo-a", 1),
				codeScanningFixture("example-org/repo-a", 2),
			},
			PagesFetched: 10,
			Truncated:    true,
		},
		secretOrg: GitHubSecretScanningAlertResult{
			Alerts: []GitHubSecretScanningAlert{
				secretScanningFixture("example-org/repo-a", 10),
				secretScanningFixture("example-org/repo-a", 11),
			},
			PagesFetched: 10,
			Truncated:    true,
		},
		codeRepos: map[string]GitHubCodeScanningAlertResult{
			"example-org/repo-a": {
				Alerts:       []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)},
				PagesFetched: 10,
				Truncated:    true,
			},
		},
		secretRepos: map[string]GitHubSecretScanningAlertResult{
			"example-org/repo-a": {
				Alerts:       []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-a", 10)},
				PagesFetched: 10,
				Truncated:    true,
			},
		},
	}

	outcome := collectWithScanningStub(t, target, stub, collectOrgTestClaim(), time.Time{})
	if outcome.Result.State != collector.ResultPartial {
		t.Fatalf("Result.State = %q, want partial", outcome.Result.State)
	}
	// Both per-repo alert (#1/#10) and org-window fallback alert (#2/#11) survive deduplicated.
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 1), collectionCoverageIncomplete, securityAlertSourceFreshnessPartial, true, 10, reasonCodeScanningPageLimit)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), collectionCoverageIncomplete, securityAlertSourceFreshnessPartial, true, 10, reasonCodeScanningPageLimit)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 10), collectionCoverageIncomplete, securityAlertSourceFreshnessPartial, true, 10, reasonSecretScanningPageLimit)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 11), collectionCoverageIncomplete, securityAlertSourceFreshnessPartial, true, 10, reasonSecretScanningPageLimit)
}

func TestSecretScanningIncompleteStampedCoverageAdmission(t *testing.T) {
	t.Parallel()

	target := scanningRepoTarget()
	target.CodeScanningAlerts = false
	stub := &scanningFanoutStub{
		depRepo: GitHubDependabotAlertResult{PagesFetched: 1, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)},
		secretRepos: map[string]GitHubSecretScanningAlertResult{
			"example-org/example-repo": {
				Alerts:       []GitHubSecretScanningAlert{secretScanningFixture("example-org/example-repo", 7)},
				PagesFetched: 10,
				Truncated:    true,
			},
		},
	}
	outcome := collectWithScanningStub(t, target, stub, collectTestClaim(), time.Time{})
	fact := findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 7)
	assertScanningCoverage(t, fact, collectionCoverageIncomplete, securityAlertSourceFreshnessPartial, true, 10, reasonSecretScanningPageLimit)
	if _, err := scanningValidator().ValidateResult(outcome.Result); err != nil {
		t.Fatalf("ValidateResult(incomplete stamped secret scanning) error = %v, want admission", err)
	}
}
