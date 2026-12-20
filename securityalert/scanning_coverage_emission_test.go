// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"reflect"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"
	securityalertv1 "github.com/eshu-hq/eshu-sdk/factschema/securityalert/v1"
)

func coverageFactsOf(facts []collector.Fact) []collector.Fact {
	var out []collector.Fact
	for _, fact := range facts {
		if fact.Kind == KindScanningCoverage {
			out = append(out, fact)
		}
	}
	return out
}

func decodeCoverageFact(t *testing.T, fact collector.Fact) securityalertv1.ScanningCoverage {
	t.Helper()
	decoded, err := factschema.DecodeSecurityAlertScanningCoverage(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeSecurityAlertScanningCoverage() error = %v payload=%v", err, fact.Payload)
	}
	return decoded
}

func findCoverageFact(t *testing.T, facts []collector.Fact, alertKind string) collector.Fact {
	t.Helper()
	for _, fact := range coverageFactsOf(facts) {
		if fact.Payload["alert_kind"] == alertKind {
			return fact
		}
	}
	t.Fatalf("scanning_coverage fact for %q not found in %d facts", alertKind, len(facts))
	return collector.Fact{}
}

func assertCoverageVerdict(
	t *testing.T, fact collector.Fact, wantState, wantFreshness string,
	wantTruncated bool, wantPages, wantCount int64, wantReasons []string,
) {
	t.Helper()
	decoded := decodeCoverageFact(t, fact)
	if decoded.CollectionCoverageState != wantState {
		t.Errorf("%s state = %q, want %q", decoded.AlertKind, decoded.CollectionCoverageState, wantState)
	}
	if got, ok := fact.Payload["collection_truncated"]; !ok || got != wantTruncated {
		t.Errorf("%s payload collection_truncated = %v (present=%v), want explicit %v", decoded.AlertKind, got, ok, wantTruncated)
	}
	if decoded.CollectionTruncated != wantTruncated {
		t.Errorf("%s truncated = %v, want %v", decoded.AlertKind, decoded.CollectionTruncated, wantTruncated)
	}
	if decoded.CollectionPagesFetched == nil || *decoded.CollectionPagesFetched != wantPages {
		t.Errorf("%s pages = %v, want %d", decoded.AlertKind, decoded.CollectionPagesFetched, wantPages)
	}
	if decoded.AlertCount == nil || *decoded.AlertCount != wantCount {
		t.Errorf("%s alert_count = %v, want %d", decoded.AlertKind, decoded.AlertCount, wantCount)
	}
	if got := deref(decoded.SourceFreshness); got != wantFreshness {
		t.Errorf("%s source_freshness = %q, want %q", decoded.AlertKind, got, wantFreshness)
	}
	if !reflect.DeepEqual(decoded.CollectionIncompleteReasons, wantReasons) {
		t.Errorf("%s reasons = %v, want %v", decoded.AlertKind, decoded.CollectionIncompleteReasons, wantReasons)
	}
}

func emptyDepRepo() GitHubDependabotAlertResult {
	return GitHubDependabotAlertResult{PagesFetched: 1, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)}
}

func TestScanningCoverageDisabledSurfaceEmitsNone(t *testing.T) {
	t.Parallel()
	target := scanningRepoTarget()
	target.CodeScanningAlerts = true
	target.SecretScanningAlerts = false
	stub := &scanningFanoutStub{
		depRepo:   emptyDepRepo(),
		codeRepos: map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {PagesFetched: 1}},
	}
	outcome := collectWithScanningStub(t, target, stub, collectTestClaim(), time.Time{})
	got := coverageFactsOf(outcome.Result.Facts)
	if len(got) != 1 || got[0].Payload["alert_kind"] != "code_scanning" {
		t.Fatalf("coverage facts = %v, want only code_scanning (secret disabled emits none)", got)
	}

	target.CodeScanningAlerts = false
	stub2 := &scanningFanoutStub{depRepo: emptyDepRepo()}
	outcome2 := collectWithScanningStub(t, target, stub2, collectTestClaim(), time.Time{})
	if got := coverageFactsOf(outcome2.Result.Facts); len(got) != 0 {
		t.Fatalf("coverage facts with both surfaces disabled = %v, want none", got)
	}
}

func TestScanningCoverageZeroAlertProvenComplete(t *testing.T) {
	t.Parallel()
	target := scanningRepoTarget()
	stub := &scanningFanoutStub{
		depRepo:     emptyDepRepo(),
		codeRepos:   map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {PagesFetched: 1}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {PagesFetched: 2}},
	}
	outcome := collectWithScanningStub(t, target, stub, collectTestClaim(), time.Time{})
	if got := coverageFactsOf(outcome.Result.Facts); len(got) != 2 {
		t.Fatalf("coverage facts = %d, want 2 per-surface verdicts", len(got))
	}
	code := findCoverageFact(t, outcome.Result.Facts, "code_scanning")
	assertCoverageVerdict(t, code, "complete", "active", false, 1, 0, nil)
	if got := decodeCoverageFact(t, code); got.Provider != ProviderGitHubCodeScanning || deref(got.CollectionStateFilter) != "all" {
		t.Errorf("code provider/filter = %q/%q", got.Provider, deref(got.CollectionStateFilter))
	}
	wantKey := sdkidentity.StableID(KindScanningCoverage, map[string]any{
		"alert_kind": "code_scanning", "provider": ProviderGitHubCodeScanning, "scope_id": target.ScopeID,
	})
	if code.StableKey != wantKey {
		t.Errorf("code StableKey = %q, want deterministic %q", code.StableKey, wantKey)
	}
	secret := findCoverageFact(t, outcome.Result.Facts, "secret_scanning")
	assertCoverageVerdict(t, secret, "complete", "active", false, 2, 0, nil)
	if got := decodeCoverageFact(t, secret); got.Provider != ProviderGitHubSecretScanning {
		t.Errorf("secret provider = %q", got.Provider)
	}
	if _, err := scanningValidator().ValidateResult(outcome.Result); err != nil {
		t.Fatalf("ValidateResult() = %v", err)
	}
}

func TestScanningCoverageMixedSurfaceCounts(t *testing.T) {
	t.Parallel()
	stub := &scanningFanoutStub{
		depRepo: emptyDepRepo(),
		codeRepos: map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {
			Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2)}, PagesFetched: 1,
		}},
		secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {PagesFetched: 1}},
	}
	outcome := collectWithScanningStub(t, scanningRepoTarget(), stub, collectTestClaim(), time.Time{})
	assertCoverageVerdict(t, findCoverageFact(t, outcome.Result.Facts, "code_scanning"), "complete", "active", false, 1, 1, nil)
	assertCoverageVerdict(t, findCoverageFact(t, outcome.Result.Facts, "secret_scanning"), "complete", "active", false, 1, 0, nil)
	if _, err := scanningValidator().ValidateResult(outcome.Result); err != nil {
		t.Fatalf("ValidateResult() = %v", err)
	}
}

func TestScanningCoverageUnavailableIsIncompleteAndChangesDigest(t *testing.T) {
	t.Parallel()
	complete := collectScanningOrg(t, scanningStub{
		orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
		code:          GitHubCodeScanningAlertResult{PagesFetched: 1},
		secret:        GitHubSecretScanningAlertResult{PagesFetched: 1},
	})
	assertCoverageVerdict(t, findCoverageFact(t, complete.Result.Facts, "secret_scanning"), "complete", "active", false, 1, 0, nil)

	for name, unavailable := range map[string]error{
		"404":         GitHubDependabotError{StatusCode: 404, Message: "fetch github secret scanning alerts"},
		"disabled403": GitHubDependabotError{StatusCode: 403, AlertsDisabled: true, Message: "fetch github secret scanning alerts"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			outcome := collectScanningOrg(t, scanningStub{
				orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
				code:          GitHubCodeScanningAlertResult{PagesFetched: 1},
				secretErr:     unavailable,
			})
			fact := findCoverageFact(t, outcome.Result.Facts, "secret_scanning")
			assertCoverageVerdict(t, fact, "incomplete", "partial", false, 0, 0, []string{warningSecretScanningUnavailable})
			if _, ok := fact.Payload["collection_state_filter"]; ok {
				t.Errorf("unavailable payload carries collection_state_filter, want omitted: %v", fact.Payload)
			}
			if outcome.Result.Generation.TrustedDeletion {
				t.Error("TrustedDeletion withheld expected for unavailable surface")
			}
			if outcome.Result.Generation.FreshnessHint == complete.Result.Generation.FreshnessHint {
				t.Error("freshness digest unchanged between unavailable and proven-complete 0, want distinct")
			}
			if _, err := scanningValidator().ValidateResult(outcome.Result); err != nil {
				t.Fatalf("ValidateResult() = %v", err)
			}
		})
	}
}

func TestScanningCoverageTruncatedAndSkippedInvalidAreIncomplete(t *testing.T) {
	t.Parallel()

	t.Run("truncated", func(t *testing.T) {
		t.Parallel()
		stub := &scanningFanoutStub{
			depRepo: emptyDepRepo(),
			codeRepos: map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {
				Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2)}, PagesFetched: 2, Truncated: true,
			}},
			secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {PagesFetched: 1}},
		}
		outcome := collectWithScanningStub(t, scanningRepoTarget(), stub, collectTestClaim(), time.Time{})
		assertCoverageVerdict(t, findCoverageFact(t, outcome.Result.Facts, "code_scanning"),
			"incomplete", "partial", true, 2, 1, []string{reasonCodeScanningPageLimit})
		assertCoverageVerdict(t, findCoverageFact(t, outcome.Result.Facts, "secret_scanning"), "complete", "active", false, 1, 0, nil)
	})

	t.Run("skipped invalid fail-closed", func(t *testing.T) {
		t.Parallel()
		invalid := codeScanningFixture("example-org/example-repo", 9)
		invalid.Rule.ID = ""
		invalidSecret := secretScanningFixture("example-org/example-repo", 8)
		invalidSecret.SecretType = ""
		stub := &scanningFanoutStub{
			depRepo: emptyDepRepo(),
			codeRepos: map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {
				Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2), invalid}, PagesFetched: 1,
			}},
			secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {
				Alerts: []GitHubSecretScanningAlert{invalidSecret}, PagesFetched: 1,
			}},
		}
		outcome := collectWithScanningStub(t, scanningRepoTarget(), stub, collectTestClaim(), time.Time{})
		if outcome.Warnings[warningInvalidCodeScanningAlert] != 1 || outcome.Warnings[warningInvalidSecretScanningAlert] != 1 {
			t.Fatalf("warnings = %v, want both invalid-skip warnings", outcome.Warnings)
		}
		assertCoverageVerdict(t, findCoverageFact(t, outcome.Result.Facts, "code_scanning"),
			"incomplete", "partial", false, 1, 1, []string{warningInvalidCodeScanningAlert})
		assertCoverageVerdict(t, findCoverageFact(t, outcome.Result.Facts, "secret_scanning"),
			"incomplete", "partial", false, 1, 0, []string{warningInvalidSecretScanningAlert})
		if _, err := scanningValidator().ValidateResult(outcome.Result); err != nil {
			t.Fatalf("ValidateResult() = %v", err)
		}
		// Digest must differ from the same emitted set without the skipped alert.
		cleanStub := &scanningFanoutStub{
			depRepo: emptyDepRepo(),
			codeRepos: map[string]GitHubCodeScanningAlertResult{"example-org/example-repo": {
				Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/example-repo", 2)}, PagesFetched: 1,
			}},
			secretRepos: map[string]GitHubSecretScanningAlertResult{"example-org/example-repo": {PagesFetched: 1}},
		}
		clean := collectWithScanningStub(t, scanningRepoTarget(), cleanStub, collectTestClaim(), time.Time{})
		if outcome.Result.Generation.FreshnessHint == clean.Result.Generation.FreshnessHint {
			t.Error("freshness digest unchanged between invalid-skipped and complete, want distinct")
		}
	})

	t.Run("fanout incomplete reasons sorted", func(t *testing.T) {
		t.Parallel()
		outcome := collectScanningOrg(t, scanningStub{
			orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
			code: GitHubCodeScanningAlertResult{
				Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 2)}, PagesFetched: 1, Truncated: true,
			},
			secret: GitHubSecretScanningAlertResult{PagesFetched: 1},
		})
		fact := findCoverageFact(t, outcome.Result.Facts, "code_scanning")
		decoded := decodeCoverageFact(t, fact)
		if decoded.CollectionCoverageState != "incomplete" || deref(decoded.SourceFreshness) != "partial" {
			t.Fatalf("code verdict = %q/%q, want incomplete/partial", decoded.CollectionCoverageState, deref(decoded.SourceFreshness))
		}
		want := []string{reasonCodeScanningPageLimit, orgWindowTruncatedReason}
		if !reflect.DeepEqual(decoded.CollectionIncompleteReasons, want) {
			t.Errorf("reasons = %v, want sorted deduplicated %v", decoded.CollectionIncompleteReasons, want)
		}
		if decoded.AlertCount == nil || *decoded.AlertCount != 1 {
			t.Errorf("alert_count = %v, want 1", decoded.AlertCount)
		}
	})
}
