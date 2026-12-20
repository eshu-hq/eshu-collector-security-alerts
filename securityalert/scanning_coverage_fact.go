// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"
	securityalertv1 "github.com/eshu-hq/eshu-sdk/factschema/securityalert/v1"
)

// surfaceUnavailableWarning returns the unavailable warning code of one
// scanning surface when the provider reported it unavailable this claim, or
// "" otherwise. It is the single source of truth for unavailable detection:
// the TrustedDeletion withholding in result.go (#9072) and the per-surface
// scanning_coverage verdict (#13065) both derive from it.
func surfaceUnavailableWarning(warnings map[string]int, code bool) string {
	if code {
		if warnings[warningCodeScanningUnavailable] > 0 {
			return warningCodeScanningUnavailable
		}
		return ""
	}
	if warnings[warningSecretScanningUnavailable] > 0 {
		return warningSecretScanningUnavailable
	}
	return ""
}

// surfaceSkippedInvalidWarning returns the skipped-invalid-alert warning code
// of one scanning surface when envelope assembly skipped a malformed alert
// this claim, or "" otherwise. A skipped alert fails the surface closed: its
// coverage verdict stays incomplete so it can never permit sweeping.
func surfaceSkippedInvalidWarning(warnings map[string]int, code bool) string {
	if code {
		if warnings[warningInvalidCodeScanningAlert] > 0 {
			return warningInvalidCodeScanningAlert
		}
		return ""
	}
	if warnings[warningInvalidSecretScanningAlert] > 0 {
		return warningInvalidSecretScanningAlert
	}
	return ""
}

// scanningSurface is the per-surface view one scanning_coverage verdict is
// derived from.
type scanningSurface struct {
	alertKind string
	provider  string
	enabled   bool
	coverage  repositoryAlertCollectionCoverage
	truncated bool
	pages     int
}

// surface returns the coverage-verdict view of one scanning surface.
func (c scanningCollection) surface(code bool) scanningSurface {
	if code {
		return scanningSurface{
			alertKind: securityalertv1.ScanningAlertKindCodeScanning,
			provider:  ProviderGitHubCodeScanning,
			enabled:   c.codeEnabled,
			coverage:  c.codeCoverage,
			truncated: c.codeTruncated,
			pages:     c.codePages,
		}
	}
	return scanningSurface{
		alertKind: securityalertv1.ScanningAlertKindSecretScanning,
		provider:  ProviderGitHubSecretScanning,
		enabled:   c.secretEnabled,
		coverage:  c.secretCoverage,
		truncated: c.secretTruncated,
		pages:     c.secretPages,
	}
}

// scanningSurfaceSourceURI returns the source URI a coverage verdict carries:
// the target's configured source URI when set, else the surface's own alerts
// endpoint on the target's API base. A zero-alert verdict has no alert URL to
// fall back to, and the SDK validator requires a source URI on every fact.
func scanningSurfaceSourceURI(target TargetConfig, code bool) string {
	if uri := strings.TrimSpace(target.SourceURI); uri != "" {
		return uri
	}
	base := strings.TrimRight(firstNonBlank(target.APIBaseURL, defaultGitHubAPIBaseURL), "/")
	surface := "secret-scanning"
	if code {
		surface = "code-scanning"
	}
	if target.IsOrganizationScope() {
		return base + "/orgs/" + target.Organization + "/" + surface + "/alerts"
	}
	return base + "/repos/" + target.Repository + "/" + surface + "/alerts"
}

// newScanningCoverageFact builds the security_alert.scanning_coverage verdict
// of one enabled scanning surface (eshu-hq/eshu#13065); a disabled surface
// emits none. Only a proven-complete read (present coverage, not truncated,
// no incomplete reasons, not unavailable, no skipped invalid alert) earns a
// complete verdict, whether it emitted zero alerts or many. An unavailable
// surface and every truncated, fan-out-incomplete, or invalid-skipped read
// stay incomplete with their bounded reasons. Non-unavailable provider
// failures never reach here: collectScanning fails the claim first.
func newScanningCoverageFact(
	ctx EnvelopeContext,
	target TargetConfig,
	collection scanningCollection,
	warnings map[string]int,
	code bool,
	emitted int,
) (collector.Fact, bool, error) {
	surface := collection.surface(code)
	if !surface.enabled {
		return collector.Fact{}, false, nil
	}
	if err := validateEnvelopeContext(ctx); err != nil {
		return collector.Fact{}, false, err
	}
	record := securityalertv1.ScanningCoverage{
		AlertKind:           surface.alertKind,
		Provider:            surface.provider,
		CollectorInstanceID: stringPtr(ctx.CollectorInstanceID),
	}
	if unavailable := surfaceUnavailableWarning(warnings, code); unavailable != "" {
		record.CollectionCoverageState = collectionCoverageIncomplete
		record.CollectionTruncated = false
		record.CollectionPagesFetched = int64Ptr(0)
		record.CollectionIncompleteReasons = []string{unavailable}
		record.SourceFreshness = stringPtr(securityAlertSourceFreshnessPartial)
		record.AlertCount = int64Ptr(0)
	} else {
		reasons := collection.surfaceIncompleteReasons(code)
		if invalid := surfaceSkippedInvalidWarning(warnings, code); invalid != "" {
			reasons = unionReasons(reasons, []string{invalid})
		}
		record.CollectionTruncated = surface.truncated
		record.CollectionPagesFetched = int64Ptr(int64(surface.pages))
		record.CollectionStateFilter = stringPtr(scanningCollectionStateFilterAll)
		record.AlertCount = int64Ptr(int64(emitted))
		if surface.truncated || len(reasons) > 0 || !surface.coverage.present {
			record.CollectionCoverageState = collectionCoverageIncomplete
			record.CollectionIncompleteReasons = reasons
			record.SourceFreshness = stringPtr(securityAlertSourceFreshnessPartial)
		} else {
			record.CollectionCoverageState = collectionCoverageComplete
			record.SourceFreshness = stringPtr(securityAlertSourceFreshnessActive)
		}
	}
	payload, err := factschema.EncodeSecurityAlertScanningCoverage(record)
	if err != nil {
		return collector.Fact{}, false, err
	}
	stableKey := sdkidentity.StableID(KindScanningCoverage, map[string]any{
		"alert_kind": surface.alertKind,
		"provider":   surface.provider,
		"scope_id":   target.ScopeID,
	})
	return scanningFact(KindScanningCoverage, ctx, stableKey, stableKey, "", payload), true, nil
}
