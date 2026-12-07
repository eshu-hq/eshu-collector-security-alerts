// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
)

// orgEnumerateStubClient serves one canned org-window read and per-repository
// reads keyed by repository, recording every call.
type orgEnumerateStubClient struct {
	org       GitHubDependabotAlertResult
	repos     map[string]GitHubDependabotAlertResult
	repoCalls []string
}

func (s *orgEnumerateStubClient) ListRepositoryAlertsPages(
	ctx context.Context,
	repository string,
	maxPages int,
) (GitHubDependabotAlertResult, error) {
	s.repoCalls = append(s.repoCalls, repository)
	if result, ok := s.repos[repository]; ok {
		return result, nil
	}
	return GitHubDependabotAlertResult{}, GitHubDependabotError{Message: "not found"}
}

func (s *orgEnumerateStubClient) ListOrganizationAlertsPages(
	ctx context.Context,
	organization string,
	maxPages int,
) (GitHubDependabotAlertResult, error) {
	return s.org, nil
}

// enumerateFixtureAlert returns a valid envelope fixture alert stamped with
// the given repository and alert number.
func enumerateFixtureAlert(repository string, number int) GitHubDependabotAlert {
	alert := goldenFixtureAlert()
	alert.Number = number
	owner, name, _ := strings.Cut(repository, "/")
	alert.Repository = GitHubDependabotRepository{
		FullName: repository,
		Name:     name,
		Owner:    GitHubDependabotRepositoryOwner{Login: owner},
	}
	return alert
}

func enumerateOrgTarget() TargetConfig {
	return TargetConfig{
		Provider:                 ProviderGitHubDependabot,
		Scope:                    TargetScopeOrganization,
		ScopeID:                  "security-alert:github:example-org",
		Organization:             "example-org",
		Token:                    "token-value",
		EnumerateOrgRepositories: true,
		MaxPages:                 1,
	}
}

// TestValidateOrgScopeWithoutAllowlistRequiresEnumerateFlag pins the
// fail-closed contract: an org target without an allowlist is rejected
// unless it explicitly opts into allowlist-free enumeration.
func TestValidateOrgScopeWithoutAllowlistRequiresEnumerateFlag(t *testing.T) {
	t.Parallel()

	target := enumerateOrgTarget()
	target.EnumerateOrgRepositories = false
	if _, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{target},
	}); err == nil {
		t.Error("NewClaimedSource(org without allowlist or enumerate flag) = nil, want fail-closed rejection")
	}
}

// TestEnumerateOrgCollectsWindowRepositoriesWithoutAllowlist is the NEW-3
// acceptance core: an org target with the enumerate flag and no static
// allowlist collects the org window without hand-listing repositories.
func TestEnumerateOrgCollectsWindowRepositoriesWithoutAllowlist(t *testing.T) {
	t.Parallel()

	org := GitHubDependabotAlertResult{
		Alerts: []GitHubDependabotAlert{
			enumerateFixtureAlert("example-org/repo-a", 1),
			enumerateFixtureAlert("example-org/repo-b", 2),
		},
		PagesFetched: 1,
		ObservedAt:   time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC),
	}
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{enumerateOrgTarget()},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return &orgEnumerateStubClient{org: org}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v, want nil for allowlist-free org mode", err)
	}
	result, err := source.Collect(context.Background(), collectOrgTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v, want nil", err)
	}
	if result.State != collector.ResultComplete {
		t.Errorf("State = %q, want complete for a complete org-window read", result.State)
	}
	if len(result.Facts) != 2 {
		t.Fatalf("len(Facts) = %d, want 2 (one per window repository)", len(result.Facts))
	}
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v, want nil", err)
	}
}

// TestEnumerateOrgFanoutReadsDiscoveredRepositories proves the per-repository
// follow-up fan-out discovers its repository set from the org window instead
// of a static allowlist.
func TestEnumerateOrgFanoutReadsDiscoveredRepositories(t *testing.T) {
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
	if len(stub.repoCalls) != 2 {
		t.Errorf("per-repository reads = %v, want one read per discovered repository", stub.repoCalls)
	}
	// A truncated org window never heals: repositories whose only alerts
	// fall past max_pages are never discovered, so the discovered set is
	// not a census and the claim stays partial with a warning even when
	// every discovered repository reads complete.
	if result.State != collector.ResultPartial {
		t.Errorf("State = %q, want partial when the org discovery window was truncated", result.State)
	}
	if len(result.Statuses) != 1 || !result.Statuses[0].Partial || result.Statuses[0].WarningCount == 0 {
		t.Errorf("Statuses = %+v, want one partial warning with a nonzero warning count", result.Statuses)
	}
	if len(result.Facts) != 2 {
		t.Errorf("len(Facts) = %d, want 2 merged per-repository facts", len(result.Facts))
	}
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v, want nil", err)
	}
}

// TestEnumerateOrgDropsCrossOwnerWindowAlerts proves enumeration stays
// fail-closed: a window alert owned by another owner is never collected,
// even in allowlist-free mode.
func TestEnumerateOrgDropsCrossOwnerWindowAlerts(t *testing.T) {
	t.Parallel()

	org := GitHubDependabotAlertResult{
		Alerts: []GitHubDependabotAlert{
			enumerateFixtureAlert("example-org/repo-a", 1),
			enumerateFixtureAlert("evil-org/repo-x", 9),
		},
		PagesFetched: 1,
		ObservedAt:   time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC),
	}
	stub := &orgEnumerateStubClient{org: org}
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
	if len(result.Facts) != 1 {
		t.Fatalf("len(Facts) = %d, want 1 (the cross-owner window alert must be dropped)", len(result.Facts))
	}
}

// enumerateOutcomeMetrics records fanout outcomes and truncated operations
// for the partial-coverage telemetry assertions.
type enumerateOutcomeMetrics struct {
	outcomes map[string]int
	truncOps map[string]int
}

func (m *enumerateOutcomeMetrics) RecordFetch(string, string, time.Duration)   {}
func (m *enumerateOutcomeMetrics) RecordRateLimited(string, int)               {}
func (m *enumerateOutcomeMetrics) RecordFactsEmitted(string, map[string]int64) {}
func (m *enumerateOutcomeMetrics) RecordTruncatedReads(_ string, operation string, count int) {
	if m.truncOps == nil {
		m.truncOps = map[string]int{}
	}
	m.truncOps[operation] += count
}

func (m *enumerateOutcomeMetrics) RecordFanoutOutcome(_ string, outcome string, count int) {
	if m.outcomes == nil {
		m.outcomes = map[string]int{}
	}
	m.outcomes[outcome] += count
}

// TestEnumerateOrgFanoutCapSkipsPastCapWithWarning proves bounded
// pagination past the 100-repo default: with a raised cap the fan-out reads
// the first repositories and reports the rest as skipped_cap with a partial
// warning instead of silently dropping them.
func TestEnumerateOrgFanoutCapSkipsPastCapWithWarning(t *testing.T) {
	t.Parallel()

	org := GitHubDependabotAlertResult{
		Alerts: []GitHubDependabotAlert{
			enumerateFixtureAlert("example-org/repo-a", 1),
			enumerateFixtureAlert("example-org/repo-b", 2),
			enumerateFixtureAlert("example-org/repo-c", 3),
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
	recorder := &enumerateOutcomeMetrics{}
	target := enumerateOrgTarget()
	target.MaxFanoutRepositories = 1
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{target},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return stub, nil
		},
		Metrics: recorder,
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v, want nil", err)
	}
	result, err := source.Collect(context.Background(), collectOrgTestClaim())
	if err != nil {
		t.Fatalf("Collect() error = %v, want nil", err)
	}
	if result.State != collector.ResultPartial {
		t.Errorf("State = %q, want partial when the fan-out cap skips repositories", result.State)
	}
	if len(result.Statuses) != 1 || !result.Statuses[0].Partial || result.Statuses[0].WarningCount == 0 {
		t.Errorf("Statuses = %+v, want one partial warning with a nonzero warning count", result.Statuses)
	}
	if recorder.outcomes[fanoutOutcomeSkippedCap] != 2 {
		t.Errorf("skipped_cap outcomes = %d, want 2 (repos past the cap)", recorder.outcomes[fanoutOutcomeSkippedCap])
	}
	if len(result.Facts) == 0 {
		t.Error("len(Facts) = 0, want window facts retained for skipped repositories")
	}
	// The skipped set is host-visible on facts: each skipped repository's
	// retained window facts carry the cap reason alongside their
	// repository identity, so the host can resume or shard from facts.
	assertFactReasons(t, result.Facts, 2, []string{"org_repository_fanout_cap_reached"})
	assertFactReasons(t, result.Facts, 3, []string{"org_repository_fanout_cap_reached"})
	// The repository read complete keeps complete coverage: no incomplete
	// reasons ride its facts.
	assertFactReasons(t, result.Facts, 1, nil)
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult(partial) error = %v, want nil", err)
	}
}

// TestMaxFanoutRepositoriesValidation pins the bound: an absurd cap fails
// closed at construction instead of issuing unbounded provider reads.
func TestMaxFanoutRepositoriesValidation(t *testing.T) {
	t.Parallel()

	target := enumerateOrgTarget()
	target.MaxFanoutRepositories = maxFanoutRepositoriesLimit + 1
	if _, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{target},
	}); err == nil {
		t.Errorf("NewClaimedSource(max_fanout_repositories=%d) = nil, want fail-closed rejection", target.MaxFanoutRepositories)
	}
}

// TestEnumeratingClientAdmitsDiscoveredRepositories proves the production
// client path for allowlist-free org targets: the wrapper learns the window
// repositories from the org read and admits their follow-up reads, while a
// repository never seen in the window stays refused and cross-host link
// discipline is unchanged.
func TestEnumeratingClientAdmitsDiscoveredRepositories(t *testing.T) {
	t.Parallel()

	window, err := json.Marshal([]GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)})
	if err != nil {
		t.Fatalf("marshal window = %v", err)
	}
	repo, err := json.Marshal([]GitHubDependabotAlert{{
		Number: 7,
		State:  "open",
		Dependency: GitHubDependabotDependency{
			ManifestPath: "package-lock.json",
			Package:      GitHubDependabotPackage{Ecosystem: "npm", Name: "left-pad"},
		},
		SecurityAdvisory: GitHubDependabotSecurityAdvisory{GHSAID: "GHSA-abcd-1234", Severity: "high"},
	}})
	if err != nil {
		t.Fatalf("marshal repo page = %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/orgs/example-org/dependabot/alerts"):
			_, _ = w.Write(window)
		case r.URL.Path == "/repos/example-org/repo-a/dependabot/alerts":
			_, _ = w.Write(repo)
		default:
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	target := enumerateOrgTarget()
	target.APIBaseURL = server.URL
	client, err := defaultClientFactory(target)
	if err != nil {
		t.Fatalf("defaultClientFactory() error = %v, want nil", err)
	}
	ctx := context.Background()
	orgResult, err := client.ListOrganizationAlertsPages(ctx, "example-org", 1)
	if err != nil {
		t.Fatalf("ListOrganizationAlertsPages() error = %v, want nil", err)
	}
	if len(orgResult.Alerts) != 1 {
		t.Fatalf("len(org alerts) = %d, want 1", len(orgResult.Alerts))
	}
	repoResult, err := client.ListRepositoryAlertsPages(ctx, "example-org/repo-a", 1)
	if err != nil {
		t.Fatalf("ListRepositoryAlertsPages(discovered) error = %v, want nil", err)
	}
	if len(repoResult.Alerts) != 1 || repoResult.Alerts[0].Number != 7 {
		t.Fatalf("repo alerts = %+v, want the discovered repository's alert", repoResult.Alerts)
	}
	if _, err := client.ListRepositoryAlertsPages(ctx, "example-org/repo-never-seen", 1); err == nil {
		t.Error("ListRepositoryAlertsPages(undiscovered) = nil, want the not-allowlisted refusal")
	}
}

// assertFactReasons pins the incomplete reasons on the fact carrying one
// provider alert number. A nil want asserts the fact carries no incomplete
// reasons at all.
func assertFactReasons(t *testing.T, facts []collector.Fact, number int, want []string) {
	t.Helper()
	for _, fact := range facts {
		raw, ok := fact.Payload["provider_alert_number"]
		if !ok {
			continue
		}
		var got int
		switch n := raw.(type) {
		case int64:
			got = int(n)
		case int:
			got = n
		case float64:
			got = int(n)
		default:
			continue
		}
		if got != number {
			continue
		}
		reasons, _ := fact.Payload["collection_incomplete_reasons"].([]string)
		if len(want) == 0 {
			if len(reasons) != 0 {
				t.Errorf("alert %d reasons = %v, want none (complete read keeps complete coverage)", number, reasons)
			}
			return
		}
		for _, reason := range want {
			if !slices.Contains(reasons, reason) {
				t.Errorf("alert %d reasons = %v, want it to contain %q", number, reasons, reason)
			}
		}
		return
	}
	t.Errorf("alert %d not found in %d facts, want its reasons %v", number, len(facts), want)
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
	if _, err := validatorForTest().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult(partial) error = %v, want nil", err)
	}
}

// TestEnumerateOrgFreshnessCoversDiscoveredSet proves the generation digest
// commits the discovered repository set, so adding a repository changes the
// freshness hint instead of being skipped as unchanged.
func TestEnumerateOrgFreshnessCoversDiscoveredSet(t *testing.T) {
	t.Parallel()

	before := securityAlertFreshnessInputFor(enumerateOrgTarget(), alertCollection{
		fanoutOutcomes: map[string]string{"example-org/repo-a": fanoutOutcomeComplete},
	})
	after := securityAlertFreshnessInputFor(enumerateOrgTarget(), alertCollection{
		fanoutOutcomes: map[string]string{
			"example-org/repo-a": fanoutOutcomeComplete,
			"example-org/repo-b": fanoutOutcomeComplete,
		},
	})
	if securityAlertFreshnessHint(before) == securityAlertFreshnessHint(after) {
		t.Error("freshness hint unchanged after the discovered set grew, want a new generation digest")
	}
}
