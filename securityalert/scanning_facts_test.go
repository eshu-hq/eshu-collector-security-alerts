// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
)

func boolPtr(value bool) *bool { return &value }

func codeScanningFixture(repository string, number int) GitHubCodeScanningAlert {
	owner, name, _ := strings.Cut(repository, "/")
	return GitHubCodeScanningAlert{
		Number:          number,
		State:           "dismissed",
		HTMLURL:         "https://github.com/" + repository + "/security/code-scanning/" + strconv.Itoa(number) + "?ref=main#frag",
		CreatedAt:       "2026-05-20T12:00:00Z",
		UpdatedAt:       "2026-05-23T10:15:00Z",
		DismissedAt:     "2026-05-23T10:15:00Z",
		DismissedReason: "false positive",
		Rule: GitHubCodeScanningRule{
			ID:                    "js/sql-injection",
			Name:                  "Database query built from user-controlled sources",
			Severity:              "error",
			SecuritySeverityLevel: "High",
			Tags:                  []string{"security", "external/cwe/cwe-089", "external/cwe/cwe-089", "external/cwe/cwe-564"},
		},
		Tool: GitHubCodeScanningTool{Name: "CodeQL", Version: "2.20.0"},
		MostRecentInstance: GitHubCodeScanningInstance{
			Ref:       "refs/heads/main",
			Category:  "/language:javascript",
			CommitSHA: "0123456789abcdef0123456789abcdef01234567",
			Location:  GitHubCodeScanningLocation{Path: "src/db.js", StartLine: 10, EndLine: 12, StartColumn: 3, EndColumn: 40},
		},
		Repository: GitHubDependabotRepository{FullName: repository, Name: name, Owner: GitHubDependabotRepositoryOwner{Login: owner}},
	}
}

func secretScanningFixture(repository string, number int) GitHubSecretScanningAlert {
	owner, name, _ := strings.Cut(repository, "/")
	return GitHubSecretScanningAlert{
		Number:                 number,
		State:                  "resolved",
		Resolution:             "revoked",
		ResolvedAt:             "2026-05-24T09:00:00Z",
		HTMLURL:                "https://github.com/" + repository + "/security/secret-scanning/" + strconv.Itoa(number),
		CreatedAt:              "2026-05-20T12:00:00Z",
		UpdatedAt:              "2026-05-24T09:00:00Z",
		SecretType:             "github_personal_access_token",
		SecretTypeDisplayName:  "GitHub Personal Access Token",
		Validity:               "inactive",
		PushProtectionBypassed: boolPtr(false),
		PubliclyLeaked:         boolPtr(false),
		MultiRepo:              boolPtr(true),
		FirstLocationDetected: &GitHubSecretScanningLocation{
			Path: "config/app.env", StartLine: 3, EndLine: 3, StartColumn: 14, EndColumn: 54,
			CommitSHA: "fedcba9876543210fedcba9876543210fedcba98",
		},
		Repository: GitHubDependabotRepository{FullName: repository, Name: name, Owner: GitHubDependabotRepositoryOwner{Login: owner}},
	}
}

func scanningContextFixture() EnvelopeContext {
	ctx := goldenFixtureContext()
	ctx.SourceURI = ""
	return ctx
}

func TestNewCodeScanningAlertFactCarriesContractMetadata(t *testing.T) {
	t.Parallel()

	fact, err := NewCodeScanningAlertFact(scanningContextFixture(), codeScanningFixture("example-org/example-repo", 7))
	if err != nil {
		t.Fatalf("NewCodeScanningAlertFact() error = %v", err)
	}
	if fact.Kind != KindCodeScanningAlert || fact.SchemaVersion != SchemaVersionV1 {
		t.Fatalf("kind/version = %q/%q", fact.Kind, fact.SchemaVersion)
	}
	decoded, err := factschema.DecodeSecurityAlertCodeScanningAlert(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeSecurityAlertCodeScanningAlert() error = %v", err)
	}
	if decoded.RuleID != "js/sql-injection" || decoded.RepositoryID != "security-alert:github:example-org/example-repo" {
		t.Errorf("rule/repository = %q/%q", decoded.RuleID, decoded.RepositoryID)
	}
	if !reflect.DeepEqual(decoded.CWEs, []string{"CWE-564", "CWE-89"}) {
		t.Errorf("CWEs = %v, want [CWE-564 CWE-89]", decoded.CWEs)
	}
	checks := map[string]string{
		"severity":         deref(decoded.Severity),
		"rule_severity":    deref(decoded.RuleSeverity),
		"tool_name":        deref(decoded.ToolName),
		"tool_version":     deref(decoded.ToolVersion),
		"file_path":        deref(decoded.FilePath),
		"provider_state":   deref(decoded.ProviderState),
		"dismissed_reason": deref(decoded.DismissedReason),
		"source_url":       deref(decoded.SourceURL),
		"provider":         deref(decoded.Provider),
	}
	want := map[string]string{
		"severity":         "high",
		"rule_severity":    "error",
		"tool_name":        "CodeQL",
		"tool_version":     "2.20.0",
		"file_path":        "src/db.js",
		"provider_state":   "dismissed",
		"dismissed_reason": "false positive",
		"source_url":       "https://github.com/example-org/example-repo/security/code-scanning/7",
		"provider":         ProviderGitHubCodeScanning,
	}
	if !reflect.DeepEqual(checks, want) {
		t.Errorf("fields = %v, want %v", checks, want)
	}
	if *decoded.StartLine != 10 || *decoded.EndLine != 12 || *decoded.StartColumn != 3 || *decoded.EndColumn != 40 {
		t.Errorf("location range = %d-%d:%d-%d", *decoded.StartLine, *decoded.EndLine, *decoded.StartColumn, *decoded.EndColumn)
	}
	if fact.SourceRef.URI != "https://github.com/example-org/example-repo/security/code-scanning/7" {
		t.Errorf("source_ref.uri = %q, want query and fragment stripped", fact.SourceRef.URI)
	}
	for _, forbidden := range []string{"message", "help", "description", "dismissed_comment"} {
		if _, ok := fact.Payload[forbidden]; ok {
			t.Errorf("payload carries free-text key %q", forbidden)
		}
	}
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func TestNewSecretScanningAlertFactCarriesOnlyMetadata(t *testing.T) {
	t.Parallel()

	fact, err := NewSecretScanningAlertFact(scanningContextFixture(), secretScanningFixture("example-org/example-repo", 3))
	if err != nil {
		t.Fatalf("NewSecretScanningAlertFact() error = %v", err)
	}
	decoded, err := factschema.DecodeSecurityAlertSecretScanningAlert(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatalf("closed-world DecodeSecurityAlertSecretScanningAlert() error = %v: payload must hold only declared keys", err)
	}
	if decoded.SecretType != "github_personal_access_token" || deref(decoded.Validity) != "inactive" || deref(decoded.Resolution) != "revoked" {
		t.Errorf("secret_type/validity/resolution = %q/%q/%q", decoded.SecretType, deref(decoded.Validity), deref(decoded.Resolution))
	}
	if deref(decoded.LocationType) != "commit" || deref(decoded.FilePath) != "config/app.env" || *decoded.StartLine != 3 {
		t.Errorf("location = %q %q %v", deref(decoded.LocationType), deref(decoded.FilePath), decoded.StartLine)
	}
	if decoded.MultiRepo == nil || !*decoded.MultiRepo {
		t.Errorf("multi_repo = %v, want true", decoded.MultiRepo)
	}
	if !reflect.DeepEqual(decoded.CorrelationAnchors, []string{"github_secret_scanning:security-alert:github:example-org/example-repo:3"}) {
		t.Errorf("correlation_anchors = %v", decoded.CorrelationAnchors)
	}
}

func TestSecretScanningDropsOutOfEnumValuesAndSkipsMissingType(t *testing.T) {
	t.Parallel()

	alert := secretScanningFixture("example-org/example-repo", 4)
	alert.Validity = "maybe"
	alert.Resolution = "closed by a person"
	fact, err := NewSecretScanningAlertFact(scanningContextFixture(), alert)
	if err != nil {
		t.Fatalf("NewSecretScanningAlertFact() error = %v", err)
	}
	for _, key := range []string{"validity", "resolution"} {
		if _, ok := fact.Payload[key]; ok {
			t.Errorf("payload carries out-of-enum %q, want it dropped", key)
		}
	}
	alert.SecretType = "  "
	_, err = NewSecretScanningAlertFact(scanningContextFixture(), alert)
	if got := skippedAlertReason(err); got != warningInvalidSecretScanningAlert {
		t.Errorf("missing secret_type skip reason = %q, want %q", got, warningInvalidSecretScanningAlert)
	}
	code := codeScanningFixture("example-org/example-repo", 5)
	code.Rule.ID = ""
	_, err = NewCodeScanningAlertFact(scanningContextFixture(), code)
	if got := skippedAlertReason(err); got != warningInvalidCodeScanningAlert {
		t.Errorf("missing rule_id skip reason = %q, want %q", got, warningInvalidCodeScanningAlert)
	}
}

// scanningStub serves a complete org Dependabot window plus scanning reads.
type scanningStub struct {
	orgWindowStub
	code      GitHubCodeScanningAlertResult
	codeErr   error
	secret    GitHubSecretScanningAlertResult
	secretErr error
}

func (s scanningStub) ListRepositoryCodeScanningAlertsPages(context.Context, string, int) (GitHubCodeScanningAlertResult, error) {
	return s.code, s.codeErr
}

func (s scanningStub) ListOrganizationCodeScanningAlertsPages(context.Context, string, int) (GitHubCodeScanningAlertResult, error) {
	return s.code, s.codeErr
}

func (s scanningStub) ListRepositorySecretScanningAlertsPages(context.Context, string, int) (GitHubSecretScanningAlertResult, error) {
	return s.secret, s.secretErr
}

func (s scanningStub) ListOrganizationSecretScanningAlertsPages(context.Context, string, int) (GitHubSecretScanningAlertResult, error) {
	return s.secret, s.secretErr
}

func scanningOrgTarget() TargetConfig {
	target := enumerateOrgTarget()
	target.CodeScanningAlerts = true
	target.SecretScanningAlerts = true
	return target
}

func scanningValidator() collector.Validator {
	declarations := make([]collector.FactDeclaration, 0, len(EmittedKinds()))
	for _, kind := range EmittedKinds() {
		declarations = append(declarations, collector.FactDeclaration{
			Kind:             kind,
			SchemaVersions:   []string{SchemaVersionV1},
			SourceConfidence: []collector.SourceConfidence{collector.SourceConfidenceReported},
		})
	}
	return collector.NewValidator(collector.Contract{ProtocolVersion: collector.ProtocolVersionV1Alpha1, Facts: declarations})
}

func collectScanningOrg(t *testing.T, stub scanningStub) CollectOutcome {
	t.Helper()
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{scanningOrgTarget()},
		ClientFactory:       func(TargetConfig) (RepositoryAlertClient, error) { return stub, nil },
		Now:                 func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	outcome, err := source.CollectWithWarnings(context.Background(), collectOrgTestClaim())
	if err != nil {
		t.Fatalf("CollectWithWarnings() error = %v", err)
	}
	return outcome
}

func TestCollectEmitsAllThreeKindsForScanningOrgTarget(t *testing.T) {
	t.Parallel()

	foreign := codeScanningFixture("other-org/elsewhere", 9)
	outcome := collectScanningOrg(t, scanningStub{
		orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
		code:          GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 2), foreign}, PagesFetched: 1},
		secret:        GitHubSecretScanningAlertResult{Alerts: []GitHubSecretScanningAlert{secretScanningFixture("example-org/repo-b", 3)}, PagesFetched: 1},
	})
	result := outcome.Result
	counts := map[string]int{}
	for _, fact := range result.Facts {
		counts[fact.Kind]++
	}
	want := map[string]int{KindRepositoryAlert: 1, KindCodeScanningAlert: 1, KindSecretScanningAlert: 1, KindScanningCoverage: 2}
	if !reflect.DeepEqual(counts, want) {
		t.Fatalf("fact kinds = %v, want %v (cross-owner alert dropped)", counts, want)
	}
	if result.State != collector.ResultComplete || !result.Generation.TrustedDeletion {
		t.Errorf("state = %q trusted = %v, want complete and trusted", result.State, result.Generation.TrustedDeletion)
	}
	if _, err := scanningValidator().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
	for _, fact := range result.Facts {
		if fact.Kind == KindSecretScanningAlert && fact.Payload["repository_id"] != "security-alert:github:example-org/repo-b" {
			t.Errorf("secret repository_id = %v", fact.Payload["repository_id"])
		}
	}
}

func TestCollectReportsUnavailableScanningSurfaceAsWarning(t *testing.T) {
	t.Parallel()

	disabled := GitHubDependabotError{StatusCode: 404, Message: "fetch github secret scanning alerts"}
	outcome := collectScanningOrg(t, scanningStub{
		orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
		code:          GitHubCodeScanningAlertResult{PagesFetched: 1},
		secretErr:     disabled,
	})
	if outcome.Result.State != collector.ResultComplete {
		t.Errorf("state = %q, want complete", outcome.Result.State)
	}
	if outcome.Warnings[warningSecretScanningUnavailable] != 1 {
		t.Errorf("warnings = %v, want secret_scanning_unavailable", outcome.Warnings)
	}
	if outcome.Result.Generation.TrustedDeletion {
		t.Error("TrustedDeletion = true with an unavailable surface, want it withheld so prior facts survive the host backstop")
	}
}

func TestCollectFailsClaimOnScanningRateLimit(t *testing.T) {
	t.Parallel()

	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{scanningOrgTarget()},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return scanningStub{
				orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
				codeErr:       GitHubDependabotError{StatusCode: 429, Message: "fetch github code scanning alerts"},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	if _, err := source.Collect(context.Background(), collectOrgTestClaim()); err == nil {
		t.Fatal("Collect() = nil, want the classified rate-limit failure")
	}
}

func TestCollectTruncatedScanningReadStaysPartial(t *testing.T) {
	t.Parallel()

	outcome := collectScanningOrg(t, scanningStub{
		orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
		code:          GitHubCodeScanningAlertResult{Alerts: []GitHubCodeScanningAlert{codeScanningFixture("example-org/repo-a", 2)}, PagesFetched: 1, Truncated: true},
		secret:        GitHubSecretScanningAlertResult{PagesFetched: 1},
	})
	result := outcome.Result
	if result.State != collector.ResultPartial || result.Generation.TrustedDeletion {
		t.Fatalf("state = %q trusted = %v, want partial and untrusted", result.State, result.Generation.TrustedDeletion)
	}
	// The enumerate org window was truncated, so the code surface carries
	// both its page-limit reason and its own org_window_truncated.
	if result.Statuses[0].WarningCount != 2 {
		t.Errorf("warning count = %d, want 2 (code_scanning_page_limit_reached, org_window_truncated)", result.Statuses[0].WarningCount)
	}
	assertScanningCoverage(t, findScanningFact(t, result.Facts, KindCodeScanningAlert, 2), "incomplete", "partial", true, 1, reasonCodeScanningPageLimit, orgWindowTruncatedReason)
	if _, err := scanningValidator().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
}

func TestNewClaimedSourceRejectsScanningWithoutScanningClient(t *testing.T) {
	t.Parallel()

	_, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets:             []TargetConfig{scanningOrgTarget()},
		ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
			return orgWindowStub{}, nil
		},
	})
	if err == nil {
		t.Fatal("NewClaimedSource() = nil, want a fail-closed scanning client error")
	}
}

func TestScanningFreshnessChangesDigestOnlyWhenEnabled(t *testing.T) {
	t.Parallel()

	target := TargetConfig{Scope: TargetScopeRepository}
	if got := scanningFreshness(target, scanningCollection{}, nil); got != nil {
		t.Fatalf("scanningFreshness(disabled) = %v, want nil so dependabot-only digests stay unchanged", got)
	}
	base := securityAlertFreshnessInput{stateFilter: "open"}
	withSecret := base
	repoScoped := secretScanningFixture("example-org/repo-a", 1)
	repoScoped.Repository = GitHubDependabotRepository{}
	withSecret.scanning = scanningFreshness(target, scanningCollection{
		secretEnabled: true,
		secret:        []GitHubSecretScanningAlert{repoScoped},
	}, nil)
	if securityAlertFreshnessHint(base) == securityAlertFreshnessHint(withSecret) {
		t.Error("digest unchanged by a secret scanning alert, want a new generation")
	}
	resolved := withSecret
	changed := repoScoped
	changed.Resolution = "false_positive"
	resolved.scanning = scanningFreshness(target, scanningCollection{secretEnabled: true, secret: []GitHubSecretScanningAlert{changed}}, nil)
	if securityAlertFreshnessHint(withSecret) == securityAlertFreshnessHint(resolved) {
		t.Error("digest unchanged by a resolution change, want a new generation")
	}
}

func TestScanningFreshnessExcludesDisallowedOrgRepositories(t *testing.T) {
	t.Parallel()

	target := scanningOrgTarget()
	target.EnumerateOrgRepositories = false
	target.AllowedRepositories = []string{"example-org/repo-a"}

	collectWith := func(t *testing.T, code []GitHubCodeScanningAlert, secret []GitHubSecretScanningAlert) collector.Result {
		t.Helper()
		source, err := NewClaimedSource(SourceConfig{
			CollectorInstanceID: "security-alert-primary",
			Targets:             []TargetConfig{target},
			ClientFactory: func(TargetConfig) (RepositoryAlertClient, error) {
				return scanningStub{
					orgWindowStub: orgWindowStub{alerts: []GitHubDependabotAlert{enumerateFixtureAlert("example-org/repo-a", 1)}},
					code:          GitHubCodeScanningAlertResult{Alerts: code, PagesFetched: 1},
					secret:        GitHubSecretScanningAlertResult{Alerts: secret, PagesFetched: 1},
				}, nil
			},
			Now: func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("NewClaimedSource() error = %v", err)
		}
		result, err := source.Collect(context.Background(), collectOrgTestClaim())
		if err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		return result
	}

	allowedCode := codeScanningFixture("example-org/repo-a", 2)
	allowedSecret := secretScanningFixture("example-org/repo-a", 3)
	baseline := collectWith(t, []GitHubCodeScanningAlert{allowedCode}, []GitHubSecretScanningAlert{allowedSecret})

	missingRepoCode := codeScanningFixture("example-org/repo-a", 4)
	missingRepoCode.Repository = GitHubDependabotRepository{}
	missingRepoSecret := secretScanningFixture("example-org/repo-a", 5)
	missingRepoSecret.Repository = GitHubDependabotRepository{}

	for _, tc := range []struct {
		name   string
		code   []GitHubCodeScanningAlert
		secret []GitHubSecretScanningAlert
	}{
		{
			name:   "excluded org code scanning alert",
			code:   []GitHubCodeScanningAlert{allowedCode, codeScanningFixture("example-org/repo-excluded", 20)},
			secret: []GitHubSecretScanningAlert{allowedSecret},
		},
		{
			name:   "excluded org secret scanning alert",
			code:   []GitHubCodeScanningAlert{allowedCode},
			secret: []GitHubSecretScanningAlert{allowedSecret, secretScanningFixture("example-org/repo-excluded", 30)},
		},
		{
			name: "excluded cross-owner and unresolved-repository alerts",
			code: []GitHubCodeScanningAlert{
				allowedCode,
				codeScanningFixture("example-org/repo-excluded", 20),
				codeScanningFixture("other-org/elsewhere", 21),
				missingRepoCode,
			},
			secret: []GitHubSecretScanningAlert{
				allowedSecret,
				secretScanningFixture("example-org/repo-excluded", 30),
				secretScanningFixture("other-org/elsewhere", 31),
				missingRepoSecret,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := collectWith(t, tc.code, tc.secret)
			if len(got.Facts) != len(baseline.Facts) {
				t.Fatalf("len(Facts) = %d, want %d", len(got.Facts), len(baseline.Facts))
			}
			if got.Generation.FreshnessHint != baseline.Generation.FreshnessHint {
				t.Errorf("FreshnessHint = %q, want %q (excluded repository alerts must not change digest)", got.Generation.FreshnessHint, baseline.Generation.FreshnessHint)
			}
		})
	}
}
