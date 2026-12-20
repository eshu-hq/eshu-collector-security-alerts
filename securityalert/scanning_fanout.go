// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"slices"
	"sort"
)

// Per-surface resumable org scanning fan-out. Each surface mirrors the
// Dependabot fan-out independently: only a truncated org read fans out,
// sequentially over that surface's own repository universe, reusing
// fanoutFailureOutcome verbatim and the unsalted fan-out cursor.

// codeScanningFanout is one code scanning org fan-out merge.
type codeScanningFanout struct {
	alerts             []GitHubCodeScanningAlert
	pagesFetched       int
	truncated          bool
	coverage           repositoryAlertCollectionCoverage
	repositoryCoverage map[string]repositoryAlertCollectionCoverage
	outcomes           map[string]string
	orgWindowTruncated bool
}

// secretScanningFanout is one secret scanning org fan-out merge.
type secretScanningFanout struct {
	alerts             []GitHubSecretScanningAlert
	pagesFetched       int
	truncated          bool
	coverage           repositoryAlertCollectionCoverage
	repositoryCoverage map[string]repositoryAlertCollectionCoverage
	outcomes           map[string]string
	orgWindowTruncated bool
}

func (s *ClaimedSource) fanOutCodeScanningOrganization(
	ctx context.Context,
	target targetRuntime,
	client ScanningAlertClient,
	org GitHubCodeScanningAlertResult,
) (codeScanningFanout, error) {
	window := make([]string, 0, len(org.Alerts))
	for _, alert := range org.Alerts {
		window = append(window, normalizeRepositoryObjectFullName(alert.Repository))
	}
	repositories := fanoutRepositoriesFor(target.config, window)
	orgCoverage := collectionCoverageFromRead(org.PagesFetched, org.Truncated, len(org.Alerts), reasonCodeScanningPageLimit)
	out := codeScanningFanout{
		pagesFetched:       orgCoverage.pagesFetched,
		coverage:           orgCoverage,
		repositoryCoverage: make(map[string]repositoryAlertCollectionCoverage, len(repositories)),
		outcomes:           make(map[string]string, len(repositories)),
		orgWindowTruncated: target.config.EnumerateOrgRepositories && org.Truncated,
	}
	if len(repositories) == 0 {
		out.alerts, out.truncated = org.Alerts, org.Truncated
		return out, nil
	}
	bound := effectiveMaxFanoutRepositories(target.config)
	cursor := newFanoutCursor(target.config.ScopeID, len(repositories), bound, target.config.FanoutRotation, s.now())
	reads := make(map[string]GitHubCodeScanningAlertResult, len(repositories))
	stopOutcome := ""
	for i, repository := range repositories {
		var outcome string
		var coverage repositoryAlertCollectionCoverage
		switch {
		case !cursor.reads(i):
			outcome = fanoutOutcomeSkippedCap
		case stopOutcome != "":
			outcome = stopOutcome
		default:
			result, err := client.ListRepositoryCodeScanningAlertsPages(ctx, repository, target.config.MaxPages)
			switch {
			case err != nil && ctx.Err() != nil:
				return codeScanningFanout{}, err
			case err != nil:
				outcome, stopOutcome = fanoutFailureOutcome(err)
			default:
				reads[repository] = result
				coverage = collectionCoverageFromRead(result.PagesFetched, result.Truncated, len(result.Alerts), reasonCodeScanningPageLimit)
				out.pagesFetched += coverage.pagesFetched
				outcome = fanoutOutcomeComplete
				if result.Truncated {
					outcome = fanoutOutcomeTruncated
					s.recordTruncatedRead(target.config, codeScanningRepositoryAlertsOperation)
				}
			}
		}
		if reason := fanoutOutcomeReason(outcome); reason != "" {
			coverage = orgCoverage
			coverage.extraReasons = []string{reason}
		}
		out.repositoryCoverage[repository] = coverage
		out.outcomes[repository] = outcome
		s.recordFanoutOutcome(target.config, outcome)
	}
	out.truncated = out.orgWindowTruncated
	for _, outcome := range out.outcomes {
		if outcome != fanoutOutcomeComplete {
			out.truncated = true
			break
		}
	}
	out.alerts = mergeCodeScanningFanoutAlerts(target.config, repositories, reads, out.outcomes, org.Alerts)
	return out, nil
}

func (s *ClaimedSource) fanOutSecretScanningOrganization(
	ctx context.Context,
	target targetRuntime,
	client ScanningAlertClient,
	org GitHubSecretScanningAlertResult,
) (secretScanningFanout, error) {
	window := make([]string, 0, len(org.Alerts))
	for _, alert := range org.Alerts {
		window = append(window, normalizeRepositoryObjectFullName(alert.Repository))
	}
	repositories := fanoutRepositoriesFor(target.config, window)
	orgCoverage := collectionCoverageFromRead(org.PagesFetched, org.Truncated, len(org.Alerts), reasonSecretScanningPageLimit)
	out := secretScanningFanout{
		pagesFetched:       orgCoverage.pagesFetched,
		coverage:           orgCoverage,
		repositoryCoverage: make(map[string]repositoryAlertCollectionCoverage, len(repositories)),
		outcomes:           make(map[string]string, len(repositories)),
		orgWindowTruncated: target.config.EnumerateOrgRepositories && org.Truncated,
	}
	if len(repositories) == 0 {
		out.alerts, out.truncated = org.Alerts, org.Truncated
		return out, nil
	}
	bound := effectiveMaxFanoutRepositories(target.config)
	cursor := newFanoutCursor(target.config.ScopeID, len(repositories), bound, target.config.FanoutRotation, s.now())
	reads := make(map[string]GitHubSecretScanningAlertResult, len(repositories))
	stopOutcome := ""
	for i, repository := range repositories {
		var outcome string
		var coverage repositoryAlertCollectionCoverage
		switch {
		case !cursor.reads(i):
			outcome = fanoutOutcomeSkippedCap
		case stopOutcome != "":
			outcome = stopOutcome
		default:
			result, err := client.ListRepositorySecretScanningAlertsPages(ctx, repository, target.config.MaxPages)
			switch {
			case err != nil && ctx.Err() != nil:
				return secretScanningFanout{}, err
			case err != nil:
				outcome, stopOutcome = fanoutFailureOutcome(err)
			default:
				reads[repository] = result
				coverage = collectionCoverageFromRead(result.PagesFetched, result.Truncated, len(result.Alerts), reasonSecretScanningPageLimit)
				out.pagesFetched += coverage.pagesFetched
				outcome = fanoutOutcomeComplete
				if result.Truncated {
					outcome = fanoutOutcomeTruncated
					s.recordTruncatedRead(target.config, secretScanningRepositoryAlertsOperation)
				}
			}
		}
		if reason := fanoutOutcomeReason(outcome); reason != "" {
			coverage = orgCoverage
			coverage.extraReasons = []string{reason}
		}
		out.repositoryCoverage[repository] = coverage
		out.outcomes[repository] = outcome
		s.recordFanoutOutcome(target.config, outcome)
	}
	out.truncated = out.orgWindowTruncated
	for _, outcome := range out.outcomes {
		if outcome != fanoutOutcomeComplete {
			out.truncated = true
			break
		}
	}
	out.alerts = mergeSecretScanningFanoutAlerts(target.config, repositories, reads, out.outcomes, org.Alerts)
	return out, nil
}

// mergeCodeScanningFanoutAlerts mirrors mergeFanoutAlerts for code
// scanning: a complete per-repository read wins, duplicates collapse on
// (repository, alert number), and per-repo alerts are stamped with the
// requested repository object the per-repo endpoint omits.
func mergeCodeScanningFanoutAlerts(
	target TargetConfig,
	repositories []string,
	reads map[string]GitHubCodeScanningAlertResult,
	outcomes map[string]string,
	orgAlerts []GitHubCodeScanningAlert,
) []GitHubCodeScanningAlert {
	type alertKey struct {
		repository string
		number     int
	}
	seen := map[alertKey]struct{}{}
	merged := make([]GitHubCodeScanningAlert, 0, len(orgAlerts))
	add := func(repository string, alert GitHubCodeScanningAlert) {
		key := alertKey{repository: repository, number: alert.Number}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		merged = append(merged, alert)
	}
	for _, repository := range repositories {
		read, ok := reads[repository]
		if !ok {
			continue
		}
		for _, alert := range read.Alerts {
			alert.Repository = fanoutRepositoryObject(repository)
			add(repository, alert)
		}
	}
	for _, alert := range orgAlerts {
		repository := normalizeRepositoryObjectFullName(alert.Repository)
		if repository == "" || !target.RepositoryAllowed(repository) {
			continue
		}
		if outcomes[repository] == fanoutOutcomeComplete {
			continue
		}
		add(repository, alert)
	}
	return merged
}

// mergeSecretScanningFanoutAlerts mirrors mergeFanoutAlerts for secret
// scanning; see mergeCodeScanningFanoutAlerts.
func mergeSecretScanningFanoutAlerts(
	target TargetConfig,
	repositories []string,
	reads map[string]GitHubSecretScanningAlertResult,
	outcomes map[string]string,
	orgAlerts []GitHubSecretScanningAlert,
) []GitHubSecretScanningAlert {
	type alertKey struct {
		repository string
		number     int
	}
	seen := map[alertKey]struct{}{}
	merged := make([]GitHubSecretScanningAlert, 0, len(orgAlerts))
	add := func(repository string, alert GitHubSecretScanningAlert) {
		key := alertKey{repository: repository, number: alert.Number}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		merged = append(merged, alert)
	}
	for _, repository := range repositories {
		read, ok := reads[repository]
		if !ok {
			continue
		}
		for _, alert := range read.Alerts {
			alert.Repository = fanoutRepositoryObject(repository)
			add(repository, alert)
		}
	}
	for _, alert := range orgAlerts {
		repository := normalizeRepositoryObjectFullName(alert.Repository)
		if repository == "" || !target.RepositoryAllowed(repository) {
			continue
		}
		if outcomes[repository] == fanoutOutcomeComplete {
			continue
		}
		add(repository, alert)
	}
	return merged
}

// codeCoverageFor returns the code scanning coverage for one alert,
// mirroring alertCollection.coverageFor per surface.
func (c scanningCollection) codeCoverageFor(alert GitHubCodeScanningAlert) repositoryAlertCollectionCoverage {
	coverage := c.codeCoverage
	if c.codeRepositoryCoverage != nil {
		if rc, ok := c.codeRepositoryCoverage[normalizeRepositoryObjectFullName(alert.Repository)]; ok {
			coverage = rc
		}
	}
	if c.codeOrgWindowTruncated && !slices.Contains(coverage.extraReasons, orgWindowTruncatedReason) {
		coverage.extraReasons = append(slices.Clone(coverage.extraReasons), orgWindowTruncatedReason)
	}
	return coverage
}

// secretCoverageFor returns the secret scanning coverage for one alert.
func (c scanningCollection) secretCoverageFor(alert GitHubSecretScanningAlert) repositoryAlertCollectionCoverage {
	coverage := c.secretCoverage
	if c.secretRepositoryCoverage != nil {
		if rc, ok := c.secretRepositoryCoverage[normalizeRepositoryObjectFullName(alert.Repository)]; ok {
			coverage = rc
		}
	}
	if c.secretOrgWindowTruncated && !slices.Contains(coverage.extraReasons, orgWindowTruncatedReason) {
		coverage.extraReasons = append(slices.Clone(coverage.extraReasons), orgWindowTruncatedReason)
	}
	return coverage
}

// surfaceIncompleteReasons returns the distinct incomplete reasons of one
// scanning surface: per-alert coverage reasons (with that surface's
// page-limit reason), fan-out outcome reasons, and the surface's own
// org-window annotation.
func (c scanningCollection) surfaceIncompleteReasons(code bool) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(reason string) {
		if reason == "" {
			return
		}
		if _, ok := seen[reason]; !ok {
			seen[reason] = struct{}{}
			out = append(out, reason)
		}
	}
	if code {
		for _, alert := range c.code {
			for _, reason := range c.codeCoverageFor(alert).incompleteReasonsWith(reasonCodeScanningPageLimit) {
				add(reason)
			}
		}
		for _, outcome := range c.codeFanoutOutcomes {
			add(fanoutOutcomeReason(outcome))
		}
		if c.codeOrgWindowTruncated {
			add(orgWindowTruncatedReason)
		}
		if len(out) == 0 && c.codeTruncated {
			add(reasonCodeScanningPageLimit)
		}
	} else {
		for _, alert := range c.secret {
			for _, reason := range c.secretCoverageFor(alert).incompleteReasonsWith(reasonSecretScanningPageLimit) {
				add(reason)
			}
		}
		for _, outcome := range c.secretFanoutOutcomes {
			add(fanoutOutcomeReason(outcome))
		}
		if c.secretOrgWindowTruncated {
			add(orgWindowTruncatedReason)
		}
		if len(out) == 0 && c.secretTruncated {
			add(reasonSecretScanningPageLimit)
		}
	}
	sort.Strings(out)
	return out
}
