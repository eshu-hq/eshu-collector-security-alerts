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

// scanningFanoutStub serves per-surface org windows and per-repo reads.
type scanningFanoutStub struct {
	depOrg       GitHubDependabotAlertResult
	depRepo      GitHubDependabotAlertResult
	codeOrg      GitHubCodeScanningAlertResult
	secretOrg    GitHubSecretScanningAlertResult
	codeRepos    map[string]GitHubCodeScanningAlertResult
	codeRepoErrs map[string]error
	codeCalls    []string
	secretRepos  map[string]GitHubSecretScanningAlertResult
	secRepoErrs  map[string]error
	secretCalls  []string
}

func (s *scanningFanoutStub) ListOrganizationAlertsPages(context.Context, string, int) (GitHubDependabotAlertResult, error) {
	return s.depOrg, nil
}

func (s *scanningFanoutStub) ListRepositoryAlertsPages(context.Context, string, int) (GitHubDependabotAlertResult, error) {
	return s.depRepo, nil
}

func (s *scanningFanoutStub) ListOrganizationCodeScanningAlertsPages(context.Context, string, int) (GitHubCodeScanningAlertResult, error) {
	return s.codeOrg, nil
}

func (s *scanningFanoutStub) ListRepositoryCodeScanningAlertsPages(_ context.Context, repository string, _ int) (GitHubCodeScanningAlertResult, error) {
	s.codeCalls = append(s.codeCalls, repository)
	if err := s.codeRepoErrs[repository]; err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	return s.codeRepos[repository], nil
}

func (s *scanningFanoutStub) ListOrganizationSecretScanningAlertsPages(context.Context, string, int) (GitHubSecretScanningAlertResult, error) {
	return s.secretOrg, nil
}

func (s *scanningFanoutStub) ListRepositorySecretScanningAlertsPages(_ context.Context, repository string, _ int) (GitHubSecretScanningAlertResult, error) {
	s.secretCalls = append(s.secretCalls, repository)
	if err := s.secRepoErrs[repository]; err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	return s.secretRepos[repository], nil
}

func collectWithScanningStub(t *testing.T, target TargetConfig, stub *scanningFanoutStub, claim collector.Claim, now time.Time) CollectOutcome {
	t.Helper()
	if now.IsZero() {
		now = time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)
	}
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{target},
		ClientFactory:       func(TargetConfig) (RepositoryAlertClient, error) { return stub, nil },
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	outcome, err := source.CollectWithWarnings(context.Background(), claim)
	if err != nil {
		t.Fatalf("CollectWithWarnings() error = %v", err)
	}
	return outcome
}

func scanningRepoTarget() TargetConfig {
	return TargetConfig{
		Provider: ProviderGitHubDependabot, Scope: TargetScopeRepository,
		ScopeID: "security-alert:github:example-org/example-repo", Repository: "example-org/example-repo",
		Token: "token-value", AllowedRepositories: []string{"example-org/example-repo"},
		MaxPages: 10, CodeScanningAlerts: true, SecretScanningAlerts: true,
	}
}

func scanningAllowlistOrgTarget() TargetConfig {
	return TargetConfig{
		Provider: ProviderGitHubDependabot, Scope: TargetScopeOrganization,
		ScopeID: "security-alert:github:example-org", Organization: "example-org",
		Token: "token-value", MaxPages: 10, CodeScanningAlerts: true, SecretScanningAlerts: true,
		AllowedRepositories: []string{"example-org/repo-a", "example-org/repo-b", "example-org/repo-c"},
	}
}

func findScanningFact(t *testing.T, facts []collector.Fact, kind string, number int) collector.Fact {
	t.Helper()
	for _, fact := range facts {
		if fact.Kind != kind {
			continue
		}
		if n, ok := fact.Payload["provider_alert_number"].(int64); ok && int(n) == number {
			return fact
		}
	}
	t.Fatalf("fact %s #%d not found in %d facts", kind, number, len(facts))
	return collector.Fact{}
}

func assertScanningCoverage(t *testing.T, fact collector.Fact, state, freshness string, truncated bool, pages int64, reasons ...string) {
	t.Helper()
	p := fact.Payload
	if p["collection_coverage_state"] != state || p["source_freshness"] != freshness {
		t.Errorf("%s #%v coverage/freshness = %v/%v, want %s/%s", fact.Kind, p["provider_alert_number"], p["collection_coverage_state"], p["source_freshness"], state, freshness)
	}
	if p["collection_truncated"] != truncated {
		t.Errorf("%s #%v collection_truncated = %v, want %v", fact.Kind, p["provider_alert_number"], p["collection_truncated"], truncated)
	}
	if p["collection_pages_fetched"] != pages {
		t.Errorf("%s #%v collection_pages_fetched = %v, want %d", fact.Kind, p["provider_alert_number"], p["collection_pages_fetched"], pages)
	}
	if p["collection_state_filter"] != "all" {
		t.Errorf("%s #%v collection_state_filter = %v, want all", fact.Kind, p["provider_alert_number"], p["collection_state_filter"])
	}
	got, _ := p["collection_incomplete_reasons"].([]string)
	for _, reason := range reasons {
		if !slices.Contains(got, reason) {
			t.Errorf("%s #%v reasons = %v, want contain %q", fact.Kind, p["provider_alert_number"], got, reason)
		}
	}
	if len(reasons) == 0 && len(got) != 0 {
		t.Errorf("%s #%v reasons = %v, want none", fact.Kind, p["provider_alert_number"], got)
	}
	if slices.Contains(got, collectionOpenPageLimitReachedReason) {
		t.Errorf("%s #%v reasons carry Dependabot page-limit reason: %v", fact.Kind, p["provider_alert_number"], got)
	}
}

func depCompleteOrg() GitHubDependabotAlertResult {
	return GitHubDependabotAlertResult{Alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}, PagesFetched: 1, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)}
}

func TestScanningCoverageRepoScopeComplete(t *testing.T) {
	t.Parallel()
	stub := &scanningFanoutStub{
		depRepo:     GitHubDependabotAlertResult{PagesFetched: 1, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)},
		codeRepos:   map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2)}, PagesFetched: 2}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/example-repo", 3)}, PagesFetched: 3}},
	}
	outcome := collectWithScanningStub(t, scanningRepoTarget(), stub, collectTestClaim(), time.Time{})
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "complete", "active", false, 2)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 3), "complete", "active", false, 3)
	if outcome.Result.State != collector.ResultComplete {
		t.Errorf("State = %q, want complete", outcome.Result.State)
	}
	if _, err := scanningValidator().ValidateResult(outcome.Result); err != nil {
		t.Fatalf("ValidateResult() = %v", err)
	}
}

func TestScanningCoverageOrgScopeComplete(t *testing.T) {
	t.Parallel()
	stub := &scanningFanoutStub{
		depOrg:    depCompleteOrg(),
		codeOrg:   GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 2)}, PagesFetched: 2},
		secretOrg: GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-b", 3)}, PagesFetched: 4},
	}
	outcome := collectWithScanningStub(t, scanningOrgTarget(), stub, collectOrgTestClaim(), time.Time{})
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "complete", "active", false, 2)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 3), "complete", "active", false, 4)
}

func TestScanningFanoutAllowlistReturnsToComplete(t *testing.T) {
	t.Parallel()
	codeA := codeScanningFixture("example-org/repo-a", 1)
	codeARepo := codeA
	codeARepo.Repository = GitHubDependabotRepository{}
	codeA2 := codeScanningFixture("example-org/repo-a", 11)
	codeA2.Repository = GitHubDependabotRepository{}
	secB := secretScanningFixture("example-org/repo-b", 2)
	secBRepo := secB
	secBRepo.Repository = GitHubDependabotRepository{}
	stub := &scanningFanoutStub{
		depOrg:    depCompleteOrg(),
		codeOrg:   GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{codeA, codeScanningFixture("example-org/repo-b", 2)}, PagesFetched: 1, Truncated: true},
		secretOrg: GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{secB}, PagesFetched: 1, Truncated: true},
		codeRepos: map[string]GitHubCodeScanningAlertResult{
			"example-org/repo-a": {Alerts: []GitHubCodeScanningAlert{codeARepo, codeA2}, PagesFetched: 2},
			"example-org/repo-b": {Alerts: []GitHubCodeScanningAlert{{Number: 2, State: "open", Rule: GitHubCodeScanningRule{ID: "go/x"}}}, PagesFetched: 1},
			"example-org/repo-c": {PagesFetched: 1},
		},
		secretRepos: map[string]GitHubSecretScanningAlertResult{
			"example-org/repo-a": {PagesFetched: 1},
			"example-org/repo-b": {Alerts: []GitHubSecretScanningAlert{secBRepo}, PagesFetched: 3},
			"example-org/repo-c": {PagesFetched: 1},
		},
	}
	outcome := collectWithScanningStub(t, scanningAllowlistOrgTarget(), stub, collectOrgTestClaim(), time.Time{})
	if outcome.Result.State != collector.ResultComplete {
		t.Errorf("State = %q, want complete after fully-read allowlist fan-out", outcome.Result.State)
	}
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 1), "complete", "active", false, 2)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 11), "complete", "active", false, 2)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 2), "complete", "active", false, 3)
	codeFact := findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 11)
	if codeFact.Payload["repository_id"] != "security-alert:github:example-org/repo-a" {
		t.Errorf("per-repo repository_id = %v, want repo-a (stamped repository object)", codeFact.Payload["repository_id"])
	}
	count := 0
	for _, f := range outcome.Result.Facts {
		if f.Kind == KindCodeScanningAlert {
			count++
		}
	}
	if count != 3 {
		t.Errorf("code facts = %d, want 3 deduped on (repository, number)", count)
	}
}

func TestScanningFanoutEnumerateDiscoversFromScanningWindow(t *testing.T) {
	t.Parallel()
	stub := &scanningFanoutStub{
		depOrg:      depCompleteOrg(),
		codeOrg:     GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-b", 2)}, PagesFetched: 1, Truncated: true},
		secretOrg:   GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-c", 3)}, PagesFetched: 1, Truncated: true},
		codeRepos:   map[string]GitHubCodeScanningAlertResult{"example-org/repo-b": {Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-b", 2)}, PagesFetched: 1}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/repo-c": {Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-c", 3)}, PagesFetched: 1}},
	}
	outcome := collectWithScanningStub(t, scanningOrgTarget(), stub, collectOrgTestClaim(), time.Time{})
	if !slices.Equal(stub.codeCalls, []string{"example-org/repo-b"}) {
		t.Errorf("code calls = %v, want [repo-b] from code window, not Dependabot window", stub.codeCalls)
	}
	if !slices.Equal(stub.secretCalls, []string{"example-org/repo-c"}) {
		t.Errorf("secret calls = %v, want [repo-c] from secret window", stub.secretCalls)
	}
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "incomplete", "partial", true, 1, orgWindowTruncatedReason)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 3), "incomplete", "partial", true, 1, orgWindowTruncatedReason)
	if outcome.Result.State != collector.ResultPartial {
		t.Errorf("State = %q, want partial", outcome.Result.State)
	}
}

func TestScanningFanoutCapSkipped(t *testing.T) {
	t.Parallel()
	target := scanningAllowlistOrgTarget()
	target.MaxFanoutRepositories = 1
	now := firstWindowTime(t, target.ScopeID, 3, 1)
	stub := &scanningFanoutStub{
		depOrg: depCompleteOrg(),
		codeOrg: GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{
			codeScanningFixture("example-org/repo-a", 1), codeScanningFixture("example-org/repo-b", 2), codeScanningFixture("example-org/repo-c", 3),
		}, PagesFetched: 1, Truncated: true},
		secretOrg: GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{
			secretScanningFixture("example-org/repo-a", 1), secretScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		codeRepos:   map[string]GitHubCodeScanningAlertResult{"example-org/repo-a": {Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)}, PagesFetched: 1}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/repo-a": {Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-a", 1)}, PagesFetched: 1}},
	}
	outcome := collectWithScanningStub(t, target, stub, collectOrgTestClaim(), now)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 1), "complete", "active", false, 1)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "incomplete", "partial", true, 1, "org_repository_fanout_cap_reached")
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 2), "incomplete", "partial", true, 1, "org_repository_fanout_cap_reached")
}

func TestScanningFanoutDisabledAndNotFoundContinue(t *testing.T) {
	t.Parallel()
	disabled := GitHubDependabotError{StatusCode: 403, AlertsDisabled: true, Message: "fetch github code scanning alerts"}
	notFound := GitHubDependabotError{StatusCode: 404, Message: "fetch github secret scanning alerts"}
	stub := &scanningFanoutStub{
		depOrg: depCompleteOrg(),
		codeOrg: GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{
			codeScanningFixture("example-org/repo-a", 1), codeScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		secretOrg: GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{
			secretScanningFixture("example-org/repo-a", 1), secretScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		codeRepos:    map[string]GitHubCodeScanningAlertResult{"example-org/repo-b": {Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-b", 2)}, PagesFetched: 1}, "example-org/repo-c": {PagesFetched: 1}},
		codeRepoErrs: map[string]error{"example-org/repo-a": disabled},
		secretRepos:  map[string]GitHubSecretScanningAlertResult{"example-org/repo-b": {Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-b", 2)}, PagesFetched: 1}, "example-org/repo-c": {PagesFetched: 1}},
		secRepoErrs:  map[string]error{"example-org/repo-a": notFound},
	}
	outcome := collectWithScanningStub(t, scanningAllowlistOrgTarget(), stub, collectOrgTestClaim(), time.Time{})
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "complete", "active", false, 1)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 2), "complete", "active", false, 1)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 1), "incomplete", "partial", true, 1, "org_repository_alerts_disabled")
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 1), "incomplete", "partial", true, 1, "org_repository_read_failed")
}

func TestScanningFanoutRateLimitedStops(t *testing.T) {
	t.Parallel()
	limited := GitHubDependabotError{StatusCode: 429, Message: "fetch github scanning alerts"}
	stub := &scanningFanoutStub{
		depOrg: depCompleteOrg(),
		codeOrg: GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{
			codeScanningFixture("example-org/repo-a", 1), codeScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		secretOrg: GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{
			secretScanningFixture("example-org/repo-a", 1), secretScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		codeRepoErrs: map[string]error{"example-org/repo-a": limited},
		secRepoErrs:  map[string]error{"example-org/repo-a": limited},
	}
	outcome := collectWithScanningStub(t, scanningAllowlistOrgTarget(), stub, collectOrgTestClaim(), time.Time{})
	if !slices.Equal(stub.codeCalls, []string{"example-org/repo-a"}) || !slices.Equal(stub.secretCalls, []string{"example-org/repo-a"}) {
		t.Errorf("calls code=%v secret=%v, want only repo-a per surface", stub.codeCalls, stub.secretCalls)
	}
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "incomplete", "partial", true, 1, "org_repository_read_rate_limited")
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 2), "incomplete", "partial", true, 1, "org_repository_read_rate_limited")
}

func TestScanningFanoutErrorStops(t *testing.T) {
	t.Parallel()
	stub := &scanningFanoutStub{
		depOrg: depCompleteOrg(),
		codeOrg: GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{
			codeScanningFixture("example-org/repo-a", 1), codeScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		secretOrg: GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{
			secretScanningFixture("example-org/repo-a", 1), secretScanningFixture("example-org/repo-b", 2),
		}, PagesFetched: 1, Truncated: true},
		codeRepoErrs: map[string]error{"example-org/repo-a": GitHubDependabotError{StatusCode: 500, Message: "fetch github code scanning alerts"}},
		secRepoErrs:  map[string]error{"example-org/repo-a": errors.New("boom")},
	}
	outcome := collectWithScanningStub(t, scanningAllowlistOrgTarget(), stub, collectOrgTestClaim(), time.Time{})
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 1), "incomplete", "partial", true, 1, "org_repository_read_failed")
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "incomplete", "partial", true, 1, "org_repository_fanout_stopped")
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 1), "incomplete", "partial", true, 1, "org_repository_read_failed")
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 2), "incomplete", "partial", true, 1, "org_repository_fanout_stopped")
}

func TestScanningCoveragePresenceGatingDirectFacts(t *testing.T) {
	t.Parallel()
	code, err := NewCodeScanningAlertFact(scanningContextFixture(), codeScanningFixture("example-org/example-repo", 7))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := NewSecretScanningAlertFact(scanningContextFixture(), secretScanningFixture("example-org/example-repo", 3))
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range []collector.Fact{code, secret} {
		for _, key := range []string{"source_freshness", "collection_coverage_state", "collection_truncated", "collection_pages_fetched", "collection_state_filter", "collection_incomplete_reasons"} {
			if _, ok := fact.Payload[key]; ok {
				t.Errorf("%s direct fact carries %q without coverage, want absence-gated", fact.Kind, key)
			}
		}
	}
}

func TestScanningCoverageStampZeroValueStampsNothing(t *testing.T) {
	t.Parallel()
	if _, ok := scanningCoverageStamp(nil, reasonCodeScanningPageLimit); ok {
		t.Error("nil coverage stamped, want presence-gated")
	}
	zero := repositoryAlertCollectionCoverage{}
	if _, ok := scanningCoverageStamp(&zero, reasonSecretScanningPageLimit); ok {
		t.Error("zero-value coverage stamped complete/active, want presence-gated")
	}
	present := collectionCoverageFromRead(2, false, 1, reasonCodeScanningPageLimit)
	stamp, ok := scanningCoverageStamp(&present, reasonCodeScanningPageLimit)
	if !ok || stamp.coverageState != "complete" || stamp.sourceFreshness != "active" || stamp.pagesFetched != 2 || stamp.truncated {
		t.Errorf("present stamp = %+v ok=%v, want complete/active/2/false", stamp, ok)
	}
}

func TestScanningFreshnessChangesWithFanoutAndOrgWindow(t *testing.T) {
	t.Parallel()
	target := scanningOrgTarget()
	alert := codeScanningFixture("example-org/repo-a", 1)
	base := scanningCollection{
		codeEnabled: true, code: []GitHubCodeScanningAlert{alert}, codePages: 1,
		codeCoverage: collectionCoverageFromRead(1, false, 1, reasonCodeScanningPageLimit),
	}
	digest := func(c scanningCollection) string {
		input := securityAlertFreshnessInput{stateFilter: "open"}
		input.scanning = scanningFreshness(target, c, nil)
		return securityAlertFreshnessHint(input)
	}
	fanout := base
	fanout.codeFanoutOutcomes = map[string]string{"example-org/repo-a": fanoutOutcomeSkippedCap}
	fanout.codeTruncated = true
	if digest(base) == digest(fanout) {
		t.Error("digest unchanged when fan-out outcome/truncation changes")
	}
	windowed := base
	windowed.codeOrgWindowTruncated = true
	windowed.codeTruncated = true
	if digest(base) == digest(windowed) {
		t.Error("digest unchanged when code org_window_truncated changes")
	}
	secretBase := scanningCollection{
		secretEnabled: true, secret: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-a", 1)}, secretPages: 1,
		secretCoverage: collectionCoverageFromRead(1, false, 1, reasonSecretScanningPageLimit),
	}
	secretTrunc := secretBase
	secretTrunc.secretTruncated = true
	secretTrunc.secretCoverage = collectionCoverageFromRead(1, true, 1, reasonSecretScanningPageLimit)
	if digest(secretBase) == digest(secretTrunc) {
		t.Error("digest unchanged when secret truncation/coverage changes")
	}
}

func TestScanningCoveragePerSurfaceIsolation(t *testing.T) {
	t.Parallel()
	stub := &scanningFanoutStub{
		depRepo:     GitHubDependabotAlertResult{Alerts: []GitHubDependabotAlert{goldenFixtureAlert()}, PagesFetched: 1, Truncated: true, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)},
		codeRepos:   map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2)}, PagesFetched: 2}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/example-repo", 3)}, PagesFetched: 2, Truncated: true}},
	}
	outcome := collectWithScanningStub(t, scanningRepoTarget(), stub, collectTestClaim(), time.Time{})
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindCodeScanningAlert, 2), "complete", "active", false, 2)
	assertScanningCoverage(t, findScanningFact(t, outcome.Result.Facts, KindSecretScanningAlert, 3), "incomplete", "partial", true, 2, reasonSecretScanningPageLimit)
	stub2 := &scanningFanoutStub{
		depRepo:     GitHubDependabotAlertResult{PagesFetched: 1, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)},
		codeRepos:   map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2)}, PagesFetched: 2, Truncated: true}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/example-repo", 3)}, PagesFetched: 2}},
	}
	outcome2 := collectWithScanningStub(t, scanningRepoTarget(), stub2, collectTestClaim(), time.Time{})
	assertScanningCoverage(t, findScanningFact(t, outcome2.Result.Facts, KindCodeScanningAlert, 2), "incomplete", "partial", true, 2, reasonCodeScanningPageLimit)
	assertScanningCoverage(t, findScanningFact(t, outcome2.Result.Facts, KindSecretScanningAlert, 3), "complete", "active", false, 2)
}

func TestScanningFreshnessChangesWithTruncation(t *testing.T) {
	t.Parallel()
	target := TargetConfig{Scope: TargetScopeRepository}
	alert := codeScanningFixture("example-org/repo-a", 1)
	alert.Repository = GitHubDependabotRepository{}
	complete := scanningFreshness(target, scanningCollection{codeEnabled: true, code: []GitHubCodeScanningAlert{alert}, codePages: 1}, nil)
	truncated := scanningFreshness(target, scanningCollection{codeEnabled: true, code: []GitHubCodeScanningAlert{alert}, codePages: 1, codeTruncated: true}, nil)
	base := securityAlertFreshnessInput{stateFilter: "open"}
	a, b := base, base
	a.scanning, b.scanning = complete, truncated
	if securityAlertFreshnessHint(a) == securityAlertFreshnessHint(b) {
		t.Error("digest unchanged when code scanning truncation changes, want new generation")
	}
	if got := scanningFreshness(target, scanningCollection{}, nil); got != nil {
		t.Errorf("scanningFreshness(dependabot-only) = %v, want nil", got)
	}
}

func TestEnumeratingClientAdmitsScanningDiscoveredRepositories(t *testing.T) {
	t.Parallel()
	codeWindow, _ := json.Marshal([]GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)})
	secretWindow, _ := json.Marshal([]GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-b", 2)})
	codeRepo, _ := json.Marshal([]GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 1)})
	secretRepo, _ := json.Marshal([]GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-b", 2)})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/orgs/example-org/code-scanning/alerts"):
			_, _ = w.Write(codeWindow)
		case strings.HasPrefix(r.URL.Path, "/orgs/example-org/secret-scanning/alerts"):
			_, _ = w.Write(secretWindow)
		case r.URL.Path == "/repos/example-org/repo-a/code-scanning/alerts":
			_, _ = w.Write(codeRepo)
		case r.URL.Path == "/repos/example-org/repo-b/secret-scanning/alerts":
			_, _ = w.Write(secretRepo)
		default:
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	target := scanningOrgTarget()
	target.APIBaseURL = server.URL
	client, err := defaultClientFactory(target)
	if err != nil {
		t.Fatalf("defaultClientFactory() = %v", err)
	}
	scanningClient, ok := client.(ScanningAlertClient)
	if !ok {
		t.Fatal("client does not implement ScanningAlertClient")
	}
	ctx := context.Background()
	if _, err := scanningClient.ListOrganizationCodeScanningAlertsPages(ctx, "example-org", 1); err != nil {
		t.Fatalf("org code = %v", err)
	}
	if _, err := scanningClient.ListOrganizationSecretScanningAlertsPages(ctx, "example-org", 1); err != nil {
		t.Fatalf("org secret = %v", err)
	}
	if _, err := scanningClient.ListRepositoryCodeScanningAlertsPages(ctx, "example-org/repo-a", 1); err != nil {
		t.Errorf("repo code (discovered from code window) = %v, want admitted", err)
	}
	if _, err := scanningClient.ListRepositorySecretScanningAlertsPages(ctx, "example-org/repo-b", 1); err != nil {
		t.Errorf("repo secret (discovered from secret window) = %v, want admitted", err)
	}
	if _, err := scanningClient.ListRepositoryCodeScanningAlertsPages(ctx, "example-org/repo-never-seen", 1); err == nil {
		t.Error("repo code (undiscovered) = nil, want not-allowlisted refusal")
	}
}
