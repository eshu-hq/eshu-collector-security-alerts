// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"
	securityalertv1 "github.com/eshu-hq/eshu-sdk/factschema/securityalert/v1"
)

// Skipped scanning-alert warning reasons. A provider alert missing the
// field its contract requires is skipped individually; the rest of the
// claim still emits.
const (
	warningInvalidCodeScanningAlert   = "invalid_code_scanning_alert"
	warningInvalidSecretScanningAlert = "invalid_secret_scanning_alert"
)

// scanningCollectionStateFilterAll is the collection_state_filter stamped
// on scanning facts: GitHub scanning endpoints return all states when
// unfiltered, and this producer sends no state filter.
const scanningCollectionStateFilterAll = "all"

// coverageStamp is the typed coverage view stamped through the factschema
// structs. ok=false means coverage is absent and nothing is stamped.
type coverageStamp struct {
	sourceFreshness string
	coverageState   string
	truncated       bool
	pagesFetched    int64
	reasons         []string
}

// scanningCoverageStamp derives the stamp for one scanning alert from its
// own read coverage. Presence-gating is binding: nil or zero-value
// (not-present) coverage stamps nothing and never synthesizes
// complete/active.
func scanningCoverageStamp(coverage *repositoryAlertCollectionCoverage, pageLimitReason string) (coverageStamp, bool) {
	if coverage == nil || !coverage.present {
		return coverageStamp{}, false
	}
	return coverageStamp{
		sourceFreshness: coverage.sourceFreshness(),
		coverageState:   coverage.coverageState(),
		truncated:       coverage.incomplete(),
		pagesFetched:    int64(coverage.pagesFetched),
		reasons:         coverage.incompleteReasonsWith(pageLimitReason),
	}, true
}

func boolValuePtr(value bool) *bool { return &value }

// NewCodeScanningAlertFact converts one GitHub code scanning alert into a
// security_alert.code_scanning_alert source fact. The payload is built only
// through factschema.EncodeSecurityAlertCodeScanningAlert, so it carries
// exactly the contract's metadata fields: no SARIF message, no rule help,
// and no dismissal comment.
func NewCodeScanningAlertFact(ctx EnvelopeContext, alert GitHubCodeScanningAlert) (collector.Fact, error) {
	return newCodeScanningAlertFact(ctx, alert, nil)
}

// newCodeScanningAlertFact is NewCodeScanningAlertFact with the alert's
// own read coverage; nil coverage stamps no coverage fields.
func newCodeScanningAlertFact(ctx EnvelopeContext, alert GitHubCodeScanningAlert, coverage *repositoryAlertCollectionCoverage) (collector.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return collector.Fact{}, err
	}
	if alert.Number <= 0 {
		return collector.Fact{}, &skippedAlertError{
			reason: warningInvalidCodeScanningAlert,
			cause:  fmt.Errorf("github code scanning alert number must be positive"),
		}
	}
	ruleID := strings.TrimSpace(alert.Rule.ID)
	if ruleID == "" {
		return collector.Fact{}, &skippedAlertError{
			reason: warningInvalidCodeScanningAlert,
			cause:  fmt.Errorf("github code scanning alert rule id is required"),
		}
	}
	repositoryID := envelopeRepositoryID(ctx)
	providerAlertID := scanningAlertID(ProviderGitHubCodeScanning, repositoryID, alert.Number)
	stableKey := sdkidentity.StableID(KindCodeScanningAlert, map[string]any{
		"provider":              ProviderGitHubCodeScanning,
		"provider_alert_number": alert.Number,
		"repository_id":         repositoryID,
	})
	location := alert.MostRecentInstance.Location
	cwes := codeScanningCWEs(alert.Rule.Tags)
	record := securityalertv1.CodeScanningAlert{
		RepositoryID:         repositoryID,
		RuleID:               ruleID,
		Provider:             stringPtr(ProviderGitHubCodeScanning),
		ProviderRepositoryID: optionalString(providerRepositoryLocator(alert.HTMLURL, alert.Repository, ctx)),
		RepositoryName:       optionalString(repositoryObjectName(alert.Repository)),
		ProviderAlertID:      stringPtr(providerAlertID),
		ProviderAlertNumber:  int64Ptr(int64(alert.Number)),
		ProviderState:        optionalString(strings.ToLower(strings.TrimSpace(alert.State))),
		RuleName:             optionalString(alert.Rule.Name),
		RuleSeverity:         optionalString(strings.ToLower(strings.TrimSpace(alert.Rule.Severity))),
		Severity:             optionalString(strings.ToLower(strings.TrimSpace(alert.Rule.SecuritySeverityLevel))),
		CWEs:                 cwes,
		ToolName:             optionalString(alert.Tool.Name),
		ToolVersion:          optionalString(alert.Tool.Version),
		FilePath:             optionalString(location.Path),
		StartLine:            positiveInt64(location.StartLine),
		EndLine:              positiveInt64(location.EndLine),
		StartColumn:          positiveInt64(location.StartColumn),
		EndColumn:            positiveInt64(location.EndColumn),
		Ref:                  optionalString(alert.MostRecentInstance.Ref),
		CommitSHA:            optionalString(alert.MostRecentInstance.CommitSHA),
		Category:             optionalString(alert.MostRecentInstance.Category),
		DismissedReason:      optionalString(alert.DismissedReason),
		SourceURL:            optionalString(sanitizeScanningURL(alert.HTMLURL)),
		CreatedAt:            optionalString(alert.CreatedAt),
		UpdatedAt:            optionalString(alert.UpdatedAt),
		DismissedAt:          optionalString(alert.DismissedAt),
		FixedAt:              optionalString(alert.FixedAt),
		CorrelationAnchors:   cleanStrings(append([]string{providerAlertID}, cwes...)),
		CollectorInstanceID:  stringPtr(ctx.CollectorInstanceID),
	}
	if stamp, ok := scanningCoverageStamp(coverage, reasonCodeScanningPageLimit); ok {
		record.SourceFreshness = stringPtr(stamp.sourceFreshness)
		record.CollectionCoverageState = stringPtr(stamp.coverageState)
		record.CollectionTruncated = boolValuePtr(stamp.truncated)
		record.CollectionPagesFetched = int64Ptr(stamp.pagesFetched)
		record.CollectionStateFilter = stringPtr(scanningCollectionStateFilterAll)
		record.CollectionIncompleteReasons = stamp.reasons
	}
	payload, err := factschema.EncodeSecurityAlertCodeScanningAlert(record)
	if err != nil {
		return collector.Fact{}, err
	}
	return scanningFact(KindCodeScanningAlert, ctx, stableKey, providerAlertID, alert.HTMLURL, payload), nil
}

// NewSecretScanningAlertFact converts one GitHub secret scanning alert into
// a metadata-only security_alert.secret_scanning_alert source fact.
//
// SECURITY INVARIANT: the payload is built only through
// factschema.EncodeSecurityAlertSecretScanningAlert, whose struct declares
// no raw-secret, snippet, or comment field, and the input type declares
// none either. Validity and resolution outside their closed enums are
// dropped (never echoed), so a misrouted provider value cannot ride on them.
func NewSecretScanningAlertFact(ctx EnvelopeContext, alert GitHubSecretScanningAlert) (collector.Fact, error) {
	return newSecretScanningAlertFact(ctx, alert, nil)
}

// newSecretScanningAlertFact is NewSecretScanningAlertFact with the
// alert's own read coverage; nil coverage stamps no coverage fields.
func newSecretScanningAlertFact(ctx EnvelopeContext, alert GitHubSecretScanningAlert, coverage *repositoryAlertCollectionCoverage) (collector.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return collector.Fact{}, err
	}
	if alert.Number <= 0 {
		return collector.Fact{}, &skippedAlertError{
			reason: warningInvalidSecretScanningAlert,
			cause:  fmt.Errorf("github secret scanning alert number must be positive"),
		}
	}
	secretType := strings.TrimSpace(alert.SecretType)
	if secretType == "" {
		return collector.Fact{}, &skippedAlertError{
			reason: warningInvalidSecretScanningAlert,
			cause:  fmt.Errorf("github secret scanning alert secret type is required"),
		}
	}
	repositoryID := envelopeRepositoryID(ctx)
	providerAlertID := scanningAlertID(ProviderGitHubSecretScanning, repositoryID, alert.Number)
	stableKey := sdkidentity.StableID(KindSecretScanningAlert, map[string]any{
		"provider":              ProviderGitHubSecretScanning,
		"provider_alert_number": alert.Number,
		"repository_id":         repositoryID,
	})
	record := securityalertv1.SecretScanningAlert{
		RepositoryID:           repositoryID,
		SecretType:             secretType,
		Provider:               stringPtr(ProviderGitHubSecretScanning),
		ProviderRepositoryID:   optionalString(providerRepositoryLocator(alert.HTMLURL, alert.Repository, ctx)),
		RepositoryName:         optionalString(repositoryObjectName(alert.Repository)),
		ProviderAlertID:        stringPtr(providerAlertID),
		ProviderAlertNumber:    int64Ptr(int64(alert.Number)),
		ProviderState:          optionalString(strings.ToLower(strings.TrimSpace(alert.State))),
		SecretTypeDisplayName:  optionalString(alert.SecretTypeDisplayName),
		Validity:               closedEnum(alert.Validity, securityalertv1.KnownSecretValidities),
		Resolution:             closedEnum(alert.Resolution, securityalertv1.KnownSecretResolutions),
		PushProtectionBypassed: alert.PushProtectionBypassed,
		PubliclyLeaked:         alert.PubliclyLeaked,
		MultiRepo:              alert.MultiRepo,
		SourceURL:              optionalString(sanitizeScanningURL(alert.HTMLURL)),
		CreatedAt:              optionalString(alert.CreatedAt),
		UpdatedAt:              optionalString(alert.UpdatedAt),
		ResolvedAt:             optionalString(alert.ResolvedAt),
		CorrelationAnchors:     []string{providerAlertID},
		CollectorInstanceID:    stringPtr(ctx.CollectorInstanceID),
	}
	applySecretScanningLocation(&record, alert.FirstLocationDetected)
	if stamp, ok := scanningCoverageStamp(coverage, reasonSecretScanningPageLimit); ok {
		record.SourceFreshness = stringPtr(stamp.sourceFreshness)
		record.CollectionCoverageState = stringPtr(stamp.coverageState)
		record.CollectionTruncated = boolValuePtr(stamp.truncated)
		record.CollectionPagesFetched = int64Ptr(stamp.pagesFetched)
		record.CollectionStateFilter = stringPtr(scanningCollectionStateFilterAll)
		record.CollectionIncompleteReasons = stamp.reasons
	}
	payload, err := factschema.EncodeSecurityAlertSecretScanningAlert(record)
	if err != nil {
		return collector.Fact{}, err
	}
	return scanningFact(KindSecretScanningAlert, ctx, stableKey, providerAlertID, alert.HTMLURL, payload), nil
}

// applySecretScanningLocation copies commit-location metadata from the
// alert's first reported location. Only repository-relative path, line and
// column bounds, and the commit SHA are kept; a location whose type cannot
// be told apart from its shape is omitted rather than guessed.
func applySecretScanningLocation(record *securityalertv1.SecretScanningAlert, location *GitHubSecretScanningLocation) {
	if location == nil {
		return
	}
	commitSHA := strings.TrimSpace(location.CommitSHA)
	path := strings.TrimSpace(location.Path)
	if commitSHA == "" || path == "" {
		return
	}
	locationType := "commit"
	if strings.TrimSpace(location.PageURL) != "" {
		locationType = "wiki_commit"
	}
	record.LocationType = stringPtr(locationType)
	record.CommitSHA = stringPtr(commitSHA)
	record.FilePath = stringPtr(path)
	record.StartLine = positiveInt64(location.StartLine)
	record.EndLine = positiveInt64(location.EndLine)
	record.StartColumn = positiveInt64(location.StartColumn)
	record.EndColumn = positiveInt64(location.EndColumn)
}

// scanningFact wraps an encoded scanning payload in the SDK fact envelope.
func scanningFact(kind string, ctx EnvelopeContext, stableKey, recordID, htmlURL string, payload map[string]any) collector.Fact {
	return collector.Fact{
		Kind:             kind,
		SchemaVersion:    SchemaVersionV1,
		StableKey:        stableKey,
		SourceConfidence: collector.SourceConfidenceReported,
		ObservedAt:       normalizedObservedAt(ctx.ObservedAt),
		Payload:          payload,
		SourceRef: collector.SourceRef{
			SourceSystem: CollectorKind,
			ScopeID:      ctx.ScopeID,
			GenerationID: ctx.GenerationID,
			FactKey:      stableKey,
			URI:          sanitizeScanningURL(firstNonBlank(ctx.SourceURI, htmlURL)),
			RecordID:     recordID,
		},
	}
}

// envelopeRepositoryID is the per-repository scope a fact keys on: the org
// fan-out repository scope when set, else the committed generation scope.
func envelopeRepositoryID(ctx EnvelopeContext) string {
	if r := strings.TrimSpace(ctx.RepositoryID); r != "" {
		return r
	}
	return strings.TrimSpace(ctx.ScopeID)
}

func scanningAlertID(provider, repositoryID string, number int) string {
	return strings.Join([]string{provider, strings.TrimSpace(repositoryID), strconv.Itoa(number)}, ":")
}

// codeScanningCWEs extracts CWE identifiers from rule tags such as
// "external/cwe/cwe-089", normalized to "CWE-89", de-duplicated and sorted.
func codeScanningCWEs(tags []string) []string {
	var out []string
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		const prefix = "external/cwe/cwe-"
		if !strings.HasPrefix(tag, prefix) {
			continue
		}
		digits := strings.TrimLeft(strings.TrimPrefix(tag, prefix), "0")
		if digits == "" || !allDigits(digits) {
			continue
		}
		cwe := "CWE-" + digits
		if !slices.Contains(out, cwe) {
			out = append(out, cwe)
		}
	}
	slices.Sort(out)
	return out
}

func allDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return value != ""
}

// providerRepositoryLocator returns the raw provider repository locator
// ("<host>/<owner>/<repo>") from the alert URL host and the repository
// identity, or "" when either is unknown.
func providerRepositoryLocator(htmlURL string, repository GitHubDependabotRepository, ctx EnvelopeContext) string {
	fullName := normalizeRepositoryObjectFullName(repository)
	if fullName == "" {
		fullName = strings.TrimPrefix(envelopeRepositoryID(ctx), "security-alert:github:")
		if normalizeRepositoryFullName(fullName) == "" {
			return ""
		}
	}
	parsed, err := url.Parse(strings.TrimSpace(htmlURL))
	if err != nil || parsed.Host == "" {
		return ""
	}
	return strings.ToLower(parsed.Hostname()) + "/" + fullName
}

// sanitizeScanningURL is sanitizeURL plus removal of the whole query string
// and fragment: scanning alert URLs are identity links, and nothing in a
// query string is worth the risk of carrying provider state.
func sanitizeScanningURL(raw string) string {
	cleaned := sanitizeURL(raw)
	if cleaned == "" {
		return ""
	}
	parsed, err := url.Parse(cleaned)
	if err != nil {
		return ""
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String()
}

// closedEnum returns the trimmed lowercase value when it is a closed enum
// member, else nil. The rejected value is never echoed anywhere.
func closedEnum(value string, members []string) *string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || !slices.Contains(members, value) {
		return nil
	}
	return &value
}

func optionalString(value string) *string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return &value
}

func positiveInt64(value int64) *int64 {
	if value <= 0 {
		return nil
	}
	return &value
}
