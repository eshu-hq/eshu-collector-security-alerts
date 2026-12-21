// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"sort"
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector"
)

// Scanning surface warning and incompleteness reasons. A disabled or
// unlicensed surface is a property of the target, reported as a warning; a
// read that hit max_pages is a read gap that keeps the claim partial.
const (
	warningCodeScanningUnavailable   = "code_scanning_unavailable"
	warningSecretScanningUnavailable = "secret_scanning_unavailable"
	reasonCodeScanningPageLimit      = "code_scanning_page_limit_reached"
	reasonSecretScanningPageLimit    = "secret_scanning_page_limit_reached"
)

// scanningCollection is the code and secret scanning read of one claim.
// Coverage, fan-out outcomes, and the org-window flag are tracked per
// surface, never shared with Dependabot or the other scanning surface.
type scanningCollection struct {
	codeEnabled     bool
	secretEnabled   bool
	code            []GitHubCodeScanningAlert
	secret          []GitHubSecretScanningAlert
	codePages       int
	secretPages     int
	codeTruncated   bool
	secretTruncated bool

	codeCoverage             repositoryAlertCollectionCoverage
	secretCoverage           repositoryAlertCollectionCoverage
	codeRepositoryCoverage   map[string]repositoryAlertCollectionCoverage
	secretRepositoryCoverage map[string]repositoryAlertCollectionCoverage
	codeFanoutOutcomes       map[string]string
	secretFanoutOutcomes     map[string]string
	codeOrgWindowTruncated   bool
	secretOrgWindowTruncated bool
}

// truncated reports whether any enabled scanning read hit its page bound.
func (c scanningCollection) truncated() bool {
	return c.codeTruncated || c.secretTruncated
}

// incompleteReasons returns the scanning read-gap reasons of both
// enabled surfaces (distinctness is the caller's union).
func (c scanningCollection) incompleteReasons() []string {
	var reasons []string
	if c.codeEnabled {
		reasons = append(reasons, c.surfaceIncompleteReasons(true)...)
	}
	if c.secretEnabled {
		reasons = append(reasons, c.surfaceIncompleteReasons(false)...)
	}
	return reasons
}

// collectScanning reads the scanning surfaces the target enables: the
// organization endpoints for an org target, the repository endpoints for a
// repository target. A surface the provider reports disabled, unlicensed,
// or absent (not_found) is a warning and the claim continues; any other
// provider failure fails the claim with its classified provider failure,
// exactly like a Dependabot read failure.
func (s *ClaimedSource) collectScanning(
	ctx context.Context,
	target targetRuntime,
	warnings map[string]int,
) (scanningCollection, error) {
	cfg := target.config
	out := scanningCollection{codeEnabled: cfg.CodeScanningAlerts, secretEnabled: cfg.SecretScanningAlerts}
	if !out.codeEnabled && !out.secretEnabled {
		return out, nil
	}
	client, ok := target.client.(ScanningAlertClient)
	if !ok {
		// NewClaimedSource refuses this shape; reaching it is a wiring bug.
		return scanningCollection{}, GitHubDependabotError{Message: "github scanning client is not configured"}
	}
	if out.codeEnabled {
		var result GitHubCodeScanningAlertResult
		var err error
		if cfg.IsOrganizationScope() {
			result, err = client.ListOrganizationCodeScanningAlertsPages(ctx, cfg.Organization, cfg.MaxPages)
		} else {
			result, err = client.ListRepositoryCodeScanningAlertsPages(ctx, cfg.Repository, cfg.MaxPages)
		}
		switch {
		case err != nil && surfaceUnavailable(err) && ctx.Err() == nil:
			warnings[warningCodeScanningUnavailable]++
		case err != nil:
			return scanningCollection{}, err
		default:
			if result.Truncated {
				s.recordTruncatedRead(cfg, scanningOperation(cfg, true))
			}
			out.code, out.codePages, out.codeTruncated = result.Alerts, result.PagesFetched, result.Truncated
			out.codeCoverage = collectionCoverageFromRead(result.PagesFetched, result.Truncated, len(result.Alerts), reasonCodeScanningPageLimit)
			if cfg.IsOrganizationScope() && result.Truncated {
				fanout, ferr := s.fanOutCodeScanningOrganization(ctx, target, client, result)
				if ferr != nil {
					return scanningCollection{}, ferr
				}
				out.code, out.codePages, out.codeTruncated = fanout.alerts, fanout.pagesFetched, fanout.truncated
				out.codeCoverage = fanout.coverage
				out.codeRepositoryCoverage = fanout.repositoryCoverage
				out.codeFanoutOutcomes = fanout.outcomes
				out.codeOrgWindowTruncated = fanout.orgWindowTruncated
			}
		}
	}
	if out.secretEnabled {
		var result GitHubSecretScanningAlertResult
		var err error
		if cfg.IsOrganizationScope() {
			result, err = client.ListOrganizationSecretScanningAlertsPages(ctx, cfg.Organization, cfg.MaxPages)
		} else {
			result, err = client.ListRepositorySecretScanningAlertsPages(ctx, cfg.Repository, cfg.MaxPages)
		}
		switch {
		case err != nil && surfaceUnavailable(err) && ctx.Err() == nil:
			warnings[warningSecretScanningUnavailable]++
		case err != nil:
			return scanningCollection{}, err
		default:
			if result.Truncated {
				s.recordTruncatedRead(cfg, scanningOperation(cfg, false))
			}
			out.secret, out.secretPages, out.secretTruncated = result.Alerts, result.PagesFetched, result.Truncated
			out.secretCoverage = collectionCoverageFromRead(result.PagesFetched, result.Truncated, len(result.Alerts), reasonSecretScanningPageLimit)
			if cfg.IsOrganizationScope() && result.Truncated {
				fanout, ferr := s.fanOutSecretScanningOrganization(ctx, target, client, result)
				if ferr != nil {
					return scanningCollection{}, ferr
				}
				out.secret, out.secretPages, out.secretTruncated = fanout.alerts, fanout.pagesFetched, fanout.truncated
				out.secretCoverage = fanout.coverage
				out.secretRepositoryCoverage = fanout.repositoryCoverage
				out.secretFanoutOutcomes = fanout.outcomes
				out.secretOrgWindowTruncated = fanout.orgWindowTruncated
			}
		}
	}
	return out, nil
}

// surfaceUnavailable reports whether a scanning read failed because the
// surface is absent, disabled, or unlicensed for the target (not_found,
// including a 403 the provider marked disabled).
func surfaceUnavailable(err error) bool {
	var providerErr GitHubDependabotError
	if !isProviderError(err, &providerErr) {
		return false
	}
	return providerErr.StatusCode != 0 && providerErr.FailureClass() == GitHubDependabotFailureNotFound
}

func scanningOperation(target TargetConfig, code bool) string {
	switch {
	case code && target.IsOrganizationScope():
		return codeScanningOrganizationAlertsOperation
	case code:
		return codeScanningRepositoryAlertsOperation
	case target.IsOrganizationScope():
		return secretScanningOrganizationAlertsOperation
	default:
		return secretScanningRepositoryAlertsOperation
	}
}

// scanningEnvelopes assembles the code and secret scanning facts, then one
// scanning_coverage verdict per enabled surface (#13065). Org alerts resolve
// their per-repository scope from the alert's repository object and honor the
// same collection boundary as Dependabot alerts; an alert missing its
// required field is skipped under a bounded warning reason. The verdicts are
// built last so their alert counts and invalid-skip reasons reflect the
// emitted facts exactly.
func (s *ClaimedSource) scanningEnvelopes(
	claim collector.Claim,
	target TargetConfig,
	collection alertCollection,
	warnings map[string]int,
) ([]collector.Fact, error) {
	scanning := collection.scanning
	facts := make([]collector.Fact, 0, len(scanning.code)+len(scanning.secret)+2)
	codeEmitted, secretEmitted := 0, 0
	for _, alert := range scanning.code {
		ctx, ok := s.scanningContext(claim, target, collection, alert.Repository)
		if !ok {
			continue
		}
		coverage := scanning.codeCoverageFor(alert)
		fact, err := newCodeScanningAlertFact(ctx, alert, &coverage)
		if reason := skippedAlertReason(err); reason != "" {
			warnings[reason]++
			continue
		}
		if err != nil {
			return nil, err
		}
		facts = append(facts, fact)
		codeEmitted++
	}
	for _, alert := range scanning.secret {
		ctx, ok := s.scanningContext(claim, target, collection, alert.Repository)
		if !ok {
			continue
		}
		coverage := scanning.secretCoverageFor(alert)
		fact, err := newSecretScanningAlertFact(ctx, alert, &coverage)
		if reason := skippedAlertReason(err); reason != "" {
			warnings[reason]++
			continue
		}
		if err != nil {
			return nil, err
		}
		facts = append(facts, fact)
		secretEmitted++
	}
	for _, surface := range []struct {
		code    bool
		emitted int
	}{{true, codeEmitted}, {false, secretEmitted}} {
		coverageCtx := EnvelopeContext{
			ScopeID:             target.ScopeID,
			GenerationID:        claim.GenerationID,
			CollectorInstanceID: s.collectorInstanceID,
			ObservedAt:          collection.observedAt,
			SourceURI:           scanningSurfaceSourceURI(target, surface.code),
		}
		fact, ok, err := newScanningCoverageFact(coverageCtx, target, scanning, warnings, surface.code, surface.emitted)
		if err != nil {
			return nil, err
		}
		if ok {
			facts = append(facts, fact)
		}
	}
	return facts, nil
}

// scanningContext builds the envelope context for one scanning alert. For
// an org target it returns false when the alert's repository cannot be
// resolved or lies outside the collection boundary.
func (s *ClaimedSource) scanningContext(
	claim collector.Claim,
	target TargetConfig,
	collection alertCollection,
	repository GitHubDependabotRepository,
) (EnvelopeContext, bool) {
	fullName, ok := scanningRepository(target, repository)
	if !ok {
		return EnvelopeContext{}, false
	}
	ctx := EnvelopeContext{
		ScopeID:             target.ScopeID,
		GenerationID:        claim.GenerationID,
		CollectorInstanceID: s.collectorInstanceID,
		ObservedAt:          collection.observedAt,
		SourceURI:           target.SourceURI,
	}
	if target.IsOrganizationScope() {
		ctx.RepositoryID = "security-alert:github:" + fullName
	}
	return ctx, true
}

// scanningRepository resolves the repository full name of one scanning alert
// against the target's collection boundary. Repository targets accept every
// alert from their repository endpoint; org targets require a resolved
// repository allowed by the target boundary.
func scanningRepository(target TargetConfig, repository GitHubDependabotRepository) (string, bool) {
	fullName := normalizeRepositoryObjectFullName(repository)
	if !target.IsOrganizationScope() {
		return fullName, true
	}
	if fullName == "" || !target.RepositoryAllowed(fullName) {
		return "", false
	}
	return fullName, true
}

// scanningFreshnessSnapshot is the provider truth one scanning alert
// contributes to the freshness digest. It carries metadata only.
type scanningFreshnessSnapshot struct {
	Repository string `json:"repository,omitempty"`
	Number     int    `json:"number"`
	State      string `json:"state"`
	Detail     string `json:"detail"`
	Location   string `json:"location"`
	UpdatedAt  string `json:"updated_at"`
	ClosedAt   string `json:"closed_at"`
}

// scanningFreshness returns the digest sections of the enabled scanning
// surfaces, or nil when none is enabled, so a Dependabot-only target keeps
// its digest unchanged. Per-surface truncated flags, fan-out outcomes,
// org-window flags, coverage/incomplete reasons, and the unavailable and
// invalid-skip warning flags are included so every scanning-enabled feed
// hashes differently once to commit a generation carrying the coverage
// fields, and so an unavailable or invalid-skipped read never hashes like a
// proven-complete read with the same emitted alerts. Org alerts outside the
// target's collection boundary are excluded so the digest matches
// scanningContext.
func scanningFreshness(target TargetConfig, scanning scanningCollection, warnings map[string]int) map[string]any {
	if !scanning.codeEnabled && !scanning.secretEnabled {
		return nil
	}
	out := map[string]any{}
	if scanning.codeEnabled {
		snapshots := make([]scanningFreshnessSnapshot, 0, len(scanning.code))
		for _, alert := range scanning.code {
			repository, ok := scanningRepository(target, alert.Repository)
			if !ok {
				continue
			}
			location := alert.MostRecentInstance.Location
			snapshots = append(snapshots, scanningFreshnessSnapshot{
				Repository: repository,
				Number:     alert.Number,
				State:      strings.TrimSpace(alert.State),
				Detail:     strings.TrimSpace(alert.Rule.ID) + "|" + strings.TrimSpace(alert.DismissedReason),
				Location:   strings.TrimSpace(location.Path) + "|" + strings.TrimSpace(alert.MostRecentInstance.CommitSHA),
				UpdatedAt:  strings.TrimSpace(alert.UpdatedAt),
				ClosedAt:   strings.TrimSpace(firstNonBlank(alert.FixedAt, alert.DismissedAt)),
			})
		}
		out["code_scanning"] = sortScanningSnapshots(snapshots)
		out["code_scanning_pages"] = scanning.codePages
		out["code_scanning_truncated"] = scanning.codeTruncated
		out["code_scanning_org_window_truncated"] = scanning.codeOrgWindowTruncated
		out["code_scanning_fanout"] = scanning.codeFanoutOutcomes
		out["code_scanning_incomplete_reasons"] = scanning.surfaceIncompleteReasons(true)
		out["code_scanning_unavailable"] = surfaceUnavailableWarning(warnings, true) != ""
		out["code_scanning_invalid_skipped"] = surfaceSkippedInvalidWarning(warnings, true) != ""
		out["code_scanning_state_filter"] = scanningCollectionStateFilterAll
	}
	if scanning.secretEnabled {
		snapshots := make([]scanningFreshnessSnapshot, 0, len(scanning.secret))
		for _, alert := range scanning.secret {
			repository, ok := scanningRepository(target, alert.Repository)
			if !ok {
				continue
			}
			location := ""
			if alert.FirstLocationDetected != nil {
				location = strings.TrimSpace(alert.FirstLocationDetected.Path) + "|" + strings.TrimSpace(alert.FirstLocationDetected.CommitSHA)
			}
			snapshots = append(snapshots, scanningFreshnessSnapshot{
				Repository: repository,
				Number:     alert.Number,
				State:      strings.TrimSpace(alert.State),
				Detail:     strings.TrimSpace(alert.SecretType) + "|" + strings.TrimSpace(alert.Resolution) + "|" + strings.TrimSpace(alert.Validity),
				Location:   location,
				UpdatedAt:  strings.TrimSpace(alert.UpdatedAt),
				ClosedAt:   strings.TrimSpace(alert.ResolvedAt),
			})
		}
		out["secret_scanning"] = sortScanningSnapshots(snapshots)
		out["secret_scanning_pages"] = scanning.secretPages
		out["secret_scanning_truncated"] = scanning.secretTruncated
		out["secret_scanning_org_window_truncated"] = scanning.secretOrgWindowTruncated
		out["secret_scanning_fanout"] = scanning.secretFanoutOutcomes
		out["secret_scanning_incomplete_reasons"] = scanning.surfaceIncompleteReasons(false)
		out["secret_scanning_unavailable"] = surfaceUnavailableWarning(warnings, false) != ""
		out["secret_scanning_invalid_skipped"] = surfaceSkippedInvalidWarning(warnings, false) != ""
		out["secret_scanning_state_filter"] = scanningCollectionStateFilterAll
	}
	return out
}

func sortScanningSnapshots(snapshots []scanningFreshnessSnapshot) []scanningFreshnessSnapshot {
	sort.Slice(snapshots, func(i, j int) bool {
		if snapshots[i].Repository != snapshots[j].Repository {
			return snapshots[i].Repository < snapshots[j].Repository
		}
		return snapshots[i].Number < snapshots[j].Number
	})
	return snapshots
}
