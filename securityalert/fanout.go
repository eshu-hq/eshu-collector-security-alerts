// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"sort"
	"strings"
)

// fanOutOrganization issues one bounded per-repository read, in fan-out
// order from the top, for each repository of the target organization, up to
// the target's effective fan-out bound. Reads run sequentially on purpose:
// they share one credential and one provider rate-limit budget. A not_found
// read, or a 403 the provider marked as Dependabot alerts disabled, is
// reported and the fan-out continues; the first read that fails any other
// way stops it instead of spending more of the budget. Only a cancelled
// claim context fails the whole claim.
//
// In allowlist mode the fan-out set is the allowlisted repositories of the
// organization, in allowlist order. In allowlist-free mode
// (EnumerateOrgRepositories) it is the distinct organization-owned
// repositories of the org window, in deterministic sorted order. A
// truncated discovery window is never a census — repositories past
// max_pages are never discovered, read, or counted as skipped — so the
// collection stays partial with an org-window reason. Repositories past
// the fan-out bound keep their org-window facts, which carry the cap
// reason alongside their repository identity.
//
// Resumable fan-out: when the fan-out set exceeds the bound, a derived
// fanoutCursor picks which bound-sized window of the set this claim reads.
// The window is stable for one rotation period (so a retry re-reads the
// same repositories) and advances each period, so every repository past
// the bound is read within at most two cycles of windows instead of the
// fan-out restarting at index 0 on every claim. Repositories outside the current window keep
// their org-window facts with the cap reason, exactly as before.
func (s *ClaimedSource) fanOutOrganization(
	ctx context.Context,
	target targetRuntime,
	org GitHubDependabotAlertResult,
) (alertCollection, error) {
	repositories := fanoutRepositories(target.config, org.Alerts)
	orgCoverage := repositoryAlertCollectionCoverageFromResult(org)
	collection := alertCollection{
		observedAt:         org.ObservedAt,
		pagesFetched:       orgCoverage.pagesFetched,
		coverage:           orgCoverage,
		repositoryCoverage: make(map[string]repositoryAlertCollectionCoverage, len(repositories)),
		fanoutOutcomes:     make(map[string]string, len(repositories)),
		// Allowlist mode names its whole universe up front, so reading
		// it completely justifies complete. Allowlist-free discovery
		// from a truncated window cannot name the repositories it never
		// saw, so the collection stays partial below.
		orgWindowTruncated: target.config.EnumerateOrgRepositories && org.Truncated,
	}
	if len(repositories) == 0 {
		// A fan-out set with no repository of the organization yields the
		// truncated single read, its digest, and the org-window page-limit
		// coverage instead of a complete-looking claim.
		return singleReadCollection(org), nil
	}
	bound := effectiveMaxFanoutRepositories(target.config)
	cursor := newFanoutCursor(target.config.ScopeID, len(repositories), bound, target.config.FanoutRotation, s.now())
	reads := make(map[string]GitHubDependabotAlertResult, len(repositories))
	// stopOutcome is set by the first read failure that is neither not_found
	// nor an alerts-disabled 403: it is the outcome every later repository
	// records instead of being read.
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
			result, err := target.client.ListRepositoryAlertsPages(ctx, repository, target.config.MaxPages)
			switch {
			case err != nil && ctx.Err() != nil:
				// A cancelled claim fails the whole claim: returning the
				// provider error lets Collect classify it for host
				// disposition instead of reporting a partial success
				// with zero facts on a claim that did not run.
				return alertCollection{}, err
			case err != nil:
				outcome, stopOutcome = fanoutFailureOutcome(err)
			default:
				reads[repository] = result
				coverage = repositoryAlertCollectionCoverageFromResult(result)
				collection.pagesFetched += coverage.pagesFetched
				outcome = fanoutOutcomeComplete
				if result.Truncated {
					outcome = fanoutOutcomeTruncated
					s.recordTruncatedRead(target.config, dependabotRepositoryAlertsOperation)
				}
			}
		}
		if reason := fanoutOutcomeReason(outcome); reason != "" {
			coverage = orgCoverage
			coverage.extraReasons = []string{reason}
		}
		collection.repositoryCoverage[repository] = coverage
		collection.fanoutOutcomes[repository] = outcome
		s.recordFanoutOutcome(target.config, outcome)
	}
	if collection.orgWindowTruncated {
		collection.truncated = true
	}
	for _, outcome := range collection.fanoutOutcomes {
		if outcome != fanoutOutcomeComplete {
			collection.truncated = true
			break
		}
	}
	collection.alerts = mergeFanoutAlerts(target.config, repositories, reads, collection.fanoutOutcomes, org.Alerts)
	return collection, nil
}

// effectiveMaxFanoutRepositories returns the per-claim fan-out bound for
// one target: the configured MaxFanoutRepositories, or the default when
// unset. Validation rejects out-of-range values at construction, so a
// non-positive value here can only come from a zero value, never from a
// bypassed check.
func effectiveMaxFanoutRepositories(target TargetConfig) int {
	if target.MaxFanoutRepositories <= 0 {
		return maxOrganizationFanoutRepositories
	}
	return target.MaxFanoutRepositories
}

// fanoutRepositories returns the ordered fan-out repository set for one org
// claim. Allowlist mode keeps allowlist order; allowlist-free mode derives
// the distinct organization-owned repositories of the org window in
// deterministic sorted order.
func fanoutRepositories(target TargetConfig, orgAlerts []GitHubDependabotAlert) []string {
	window := make([]string, 0, len(orgAlerts))
	for _, alert := range orgAlerts {
		window = append(window, normalizeOrganizationAlertRepositoryFullName(alert))
	}
	return fanoutRepositoriesFor(target, window)
}

// fanoutRepositoriesFor generalizes fanoutRepositories per surface:
// allowlist mode shares organizationFanoutRepositories; allowlist-free
// mode derives the sorted distinct target-organization repositories from
// that surface's own org window (windowRepositories).
func fanoutRepositoriesFor(target TargetConfig, windowRepositories []string) []string {
	if !target.IsOrganizationScope() || !target.EnumerateOrgRepositories {
		return organizationFanoutRepositories(target)
	}
	seen := make(map[string]struct{}, len(windowRepositories))
	var repositories []string
	for _, repository := range windowRepositories {
		if repository == "" || !target.RepositoryAllowed(repository) {
			continue
		}
		if _, ok := seen[repository]; ok {
			continue
		}
		seen[repository] = struct{}{}
		repositories = append(repositories, repository)
	}
	sort.Strings(repositories)
	return repositories
}

// organizationFanoutRepositories returns the allowlisted repositories owned
// by the target organization, in allowlist order. An allowlisted repository
// of another owner can never appear in this org's stream.
func organizationFanoutRepositories(target TargetConfig) []string {
	prefix := target.Organization + "/"
	repositories := make([]string, 0, len(target.AllowedRepositories))
	for _, repository := range target.AllowedRepositories {
		if strings.HasPrefix(repository, prefix) {
			repositories = append(repositories, repository)
		}
	}
	return repositories
}

// fanoutFailureOutcome maps a failed per-repository read to its outcome and
// to the outcome later repositories record. Only failures specific to one
// repository let the fan-out continue: not_found, and a 403 the provider
// marked as alerts-disabled. A rate limit stops the fan-out as
// rate_limited. Any other class stops it as stopped, because the next read
// against the same credential and provider would most likely fail the same
// way.
func fanoutFailureOutcome(err error) (outcome string, stop string) {
	var providerErr GitHubDependabotError
	if isProviderError(err, &providerErr) {
		class := providerErr.FailureClass()
		if class == GitHubDependabotFailureNotFound && providerErr.AlertsDisabled {
			return fanoutOutcomeAlertsDisabled, ""
		}
		switch class {
		case GitHubDependabotFailureNotFound:
			return fanoutOutcomeFailed, ""
		case GitHubDependabotFailureRateLimited:
			return fanoutOutcomeRateLimited, fanoutOutcomeRateLimited
		default:
			return fanoutOutcomeFailed, fanoutOutcomeStopped
		}
	}
	return fanoutOutcomeFailed, fanoutOutcomeStopped
}

// fanoutOutcomeReason returns the incomplete reason for a repository the
// fan-out could not read, or "" when the repository's own read applies.
func fanoutOutcomeReason(outcome string) string {
	switch outcome {
	case fanoutOutcomeFailed:
		return "org_repository_read_failed"
	case fanoutOutcomeAlertsDisabled:
		return "org_repository_alerts_disabled"
	case fanoutOutcomeRateLimited:
		return "org_repository_read_rate_limited"
	case fanoutOutcomeSkippedCap:
		return "org_repository_fanout_cap_reached"
	case fanoutOutcomeStopped:
		return "org_repository_fanout_stopped"
	default:
		return ""
	}
}

// mergeFanoutAlerts merges per-repository reads with the org window. A
// repository's own read wins: its alerts are emitted first, and org-window
// alerts for a repository whose own read was complete are dropped because
// that read is the newer, whole truth for it. Org-window alerts of every
// other collected repository are kept so a failed, rate-limited, or
// skipped read never loses facts the org window already held. Duplicates
// collapse on (repository, alert number), the same identity the stable key
// uses.
func mergeFanoutAlerts(
	target TargetConfig,
	repositories []string,
	reads map[string]GitHubDependabotAlertResult,
	outcomes map[string]string,
	orgAlerts []GitHubDependabotAlert,
) []GitHubDependabotAlert {
	type alertKey struct {
		repository string
		number     int
	}
	seen := map[alertKey]struct{}{}
	merged := make([]GitHubDependabotAlert, 0, len(orgAlerts))
	add := func(repository string, alert GitHubDependabotAlert) {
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
			// The per-repository endpoint omits the repository object, so
			// stamp the requested repository: the envelope then derives the
			// same repository_id, and so the same stable key, as the org path.
			alert.Repository = fanoutRepositoryObject(repository)
			add(repository, alert)
		}
	}
	for _, alert := range orgAlerts {
		repository := normalizeOrganizationAlertRepositoryFullName(alert)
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

// enumeratingClient adapts the production GitHub client to allowlist-free
// org targets. The production client enforces its construction-time
// allowlist before any HTTP request; in allowlist-free mode that static set
// is empty or partial, so the wrapper learns the discovered set from each
// organization read and admits follow-up per-repository reads for it. A
// repository never seen in the target organization's window stays refused
// with the same not-allowlisted failure as a static miss, and window
// alerts owned by another owner never enter the discovered set.
type enumeratingClient struct {
	target     TargetConfig
	base       GitHubDependabotClientConfig
	discovered []string
	known      map[string]struct{}
}

// newEnumeratingClient wraps the production client config for one
// allowlist-free org target.
func newEnumeratingClient(target TargetConfig, base GitHubDependabotClientConfig) *enumeratingClient {
	return &enumeratingClient{target: target, base: base}
}

// ListOrganizationAlertsPages serves the org window through the production
// client and records its organization-owned repositories for the
// follow-up reads of the same claim.
func (c *enumeratingClient) ListOrganizationAlertsPages(
	ctx context.Context,
	organization string,
	maxPages int,
) (GitHubDependabotAlertResult, error) {
	result, err := NewGitHubDependabotClient(c.base).ListOrganizationAlertsPages(ctx, organization, maxPages)
	if err != nil {
		return GitHubDependabotAlertResult{}, err
	}
	c.noteDiscovered(result.Alerts)
	return result, nil
}

// ListRepositoryAlertsPages serves one per-repository read for a discovered
// repository. Anything else fails with the production not-allowlisted
// failure, exactly as a static miss would.
func (c *enumeratingClient) ListRepositoryAlertsPages(
	ctx context.Context,
	repository string,
	maxPages int,
) (GitHubDependabotAlertResult, error) {
	return NewGitHubDependabotClient(c.discoveredConfig()).ListRepositoryAlertsPages(ctx, repository, maxPages)
}

// noteDiscovered records the target-organization repositories of one org
// window. The target predicate keeps cross-owner window alerts out, so a
// hostile or surprising window entry can never widen the read set.
func (c *enumeratingClient) noteDiscovered(alerts []GitHubDependabotAlert) {
	for _, alert := range alerts {
		c.noteDiscoveredRepository(normalizeOrganizationAlertRepositoryFullName(alert))
	}
}

// noteDiscoveredRepository records one target-organization repository
// from any surface's org window, so allowlist-free per-repository reads
// for it are admitted instead of refused as static allowlist misses.
func (c *enumeratingClient) noteDiscoveredRepository(repository string) {
	if repository == "" || !c.target.RepositoryAllowed(repository) {
		return
	}
	if c.known == nil {
		c.known = make(map[string]struct{})
	}
	if _, ok := c.known[repository]; ok {
		return
	}
	c.known[repository] = struct{}{}
	c.discovered = append(c.discovered, repository)
}

// ListOrganizationCodeScanningAlertsPages serves the org code scanning
// window through the production client and records its repositories.
func (c *enumeratingClient) ListOrganizationCodeScanningAlertsPages(
	ctx context.Context,
	organization string,
	maxPages int,
) (GitHubCodeScanningAlertResult, error) {
	result, err := NewGitHubDependabotClient(c.base).ListOrganizationCodeScanningAlertsPages(ctx, organization, maxPages)
	if err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	for _, alert := range result.Alerts {
		c.noteDiscoveredRepository(normalizeRepositoryObjectFullName(alert.Repository))
	}
	return result, nil
}

// ListOrganizationSecretScanningAlertsPages serves the org secret scanning
// window through the production client and records its repositories.
func (c *enumeratingClient) ListOrganizationSecretScanningAlertsPages(
	ctx context.Context,
	organization string,
	maxPages int,
) (GitHubSecretScanningAlertResult, error) {
	result, err := NewGitHubDependabotClient(c.base).ListOrganizationSecretScanningAlertsPages(ctx, organization, maxPages)
	if err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	for _, alert := range result.Alerts {
		c.noteDiscoveredRepository(normalizeRepositoryObjectFullName(alert.Repository))
	}
	return result, nil
}

// ListRepositoryCodeScanningAlertsPages serves one per-repository code
// scanning read for a discovered repository, refusing anything else exactly
// as a static allowlist miss.
func (c *enumeratingClient) ListRepositoryCodeScanningAlertsPages(
	ctx context.Context,
	repository string,
	maxPages int,
) (GitHubCodeScanningAlertResult, error) {
	return NewGitHubDependabotClient(c.discoveredConfig()).ListRepositoryCodeScanningAlertsPages(ctx, repository, maxPages)
}

// ListRepositorySecretScanningAlertsPages serves one per-repository secret
// scanning read for a discovered repository, refusing anything else exactly
// as a static allowlist miss.
func (c *enumeratingClient) ListRepositorySecretScanningAlertsPages(
	ctx context.Context,
	repository string,
	maxPages int,
) (GitHubSecretScanningAlertResult, error) {
	return NewGitHubDependabotClient(c.discoveredConfig()).ListRepositorySecretScanningAlertsPages(ctx, repository, maxPages)
}

// discoveredConfig is the production client config widened to the
// repositories discovered in this target's organization window.
func (c *enumeratingClient) discoveredConfig() GitHubDependabotClientConfig {
	config := c.base
	config.AllowedRepositories = append(append([]string{}, c.base.AllowedRepositories...), c.discovered...)
	return config
}
