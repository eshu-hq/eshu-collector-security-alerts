// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

func defaultClientFactory(target TargetConfig) (RepositoryAlertClient, error) {
	// A host_minted token is an hourly installation token the host mints
	// fresh per claim, exactly like a github_app mint: an alert-read 401
	// marks expiry and stays retryable so the next claim mints fresh, unlike
	// a static PAT 401 which denies terminally until the operator rotates it.
	config := GitHubDependabotClientConfig{
		BaseURL:              target.APIBaseURL,
		Token:                target.Token,
		AllowedRepositories:  target.AllowedRepositories,
		RepositoryAlertLimit: target.RepositoryAlertLimit,
		AppAuth:              target.AuthMode == AuthModeGitHubApp || target.AuthMode == AuthModeHostMinted,
		TokenProvider:        target.TokenProvider,
		States:               target.DependabotStates,
	}
	if target.IsOrganizationScope() && target.EnumerateOrgRepositories {
		// Allowlist-free org targets carry an empty (or partial) static
		// set the production client would enforce before any HTTP
		// request, so the wrapper learns the discovered set from each
		// org read and admits the follow-up reads for it.
		return newEnumeratingClient(target, config), nil
	}
	return NewGitHubDependabotClient(config), nil
}

// classifiedProviderFailure maps a source error onto the host claim
// disposition vocabulary. Terminal classes fail the claim; retryable
// classes release it for a bounded retry.
func classifiedProviderFailure(err error) transport.ProviderFailure {
	var providerErr GitHubDependabotError
	if isProviderError(err, &providerErr) {
		class := providerErr.FailureClass()
		terminal := providerErr.TerminalFailure()
		return transport.NewProviderFailure(
			ProviderGitHubDependabot, transportFailureClass(class), terminal, err,
		).WithOperation(providerErr.FailureOperation())
	}
	return transport.ClassifyProviderFailure(
		ProviderGitHubDependabot, err,
		transport.StatusPolicy{
			AuthDeniedClass: transport.FailureAuthDenied,
			NotFoundClass:   transport.FailureTerminal,
		},
		transport.FailureRetryable,
	)
}

func isProviderError(err error, target *GitHubDependabotError) bool {
	for err != nil {
		if e, ok := err.(GitHubDependabotError); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func transportFailureClass(class string) transport.FailureClass {
	switch class {
	case GitHubDependabotFailureAuthDenied:
		return transport.FailureAuthDenied
	case GitHubDependabotFailureNotFound:
		return transport.FailureNotFound
	case GitHubDependabotFailureRateLimited:
		return transport.FailureRateLimited
	case GitHubDependabotFailureTerminal:
		return transport.FailureTerminal
	default:
		return transport.FailureRetryable
	}
}

// validateTarget normalizes and validates one target. A half-configured
// credential or scope shape fails closed at construction, never at first
// claim.
func validateTarget(target TargetConfig) (TargetConfig, error) {
	target.Provider = strings.TrimSpace(target.Provider)
	if target.Provider == "" {
		target.Provider = ProviderGitHubDependabot
	}
	target.Scope = strings.TrimSpace(target.Scope)
	if target.Scope == "" {
		target.Scope = TargetScopeRepository
	}
	target.ScopeID = strings.TrimSpace(target.ScopeID)
	target.Repository = normalizeRepository(target.Repository)
	target.Organization = normalizeOrganization(target.Organization)
	target.Token = strings.TrimSpace(target.Token)
	target.AuthMode = strings.ToLower(strings.TrimSpace(target.AuthMode))
	if target.AuthMode == "" {
		target.AuthMode = AuthModeTokenEnv
	}
	target.GitHubAppID = strings.TrimSpace(target.GitHubAppID)
	target.GitHubAppInstallationID = strings.TrimSpace(target.GitHubAppInstallationID)
	target.GitHubAppPrivateKey = strings.TrimSpace(target.GitHubAppPrivateKey)
	target.APIBaseURL = strings.TrimRight(strings.TrimSpace(target.APIBaseURL), "/")
	target.SourceURI = strings.TrimSpace(target.SourceURI)
	target.AllowedRepositories = cleanRepositories(target.AllowedRepositories)
	if target.Provider != ProviderGitHubDependabot {
		if target.Provider == "" {
			return TargetConfig{}, fmt.Errorf("provider is required")
		}
		return TargetConfig{}, fmt.Errorf("unsupported security alert provider %q", target.Provider)
	}
	if target.ScopeID == "" {
		return TargetConfig{}, fmt.Errorf("scope_id is required")
	}
	if strings.Contains(target.ScopeID, shardMarker) {
		// Shard expansion is host-owned after extraction; a marker scope_id
		// names a host plan, not a configured target.
		return TargetConfig{}, fmt.Errorf("scope_id must not contain the reserved %q marker", shardMarker)
	}
	if strings.Contains(target.ScopeID, retirementMarker) {
		return TargetConfig{}, fmt.Errorf("scope_id must not contain the reserved %q marker", retirementMarker)
	}
	switch target.AuthMode {
	case AuthModeTokenEnv, AuthModeHostMinted:
		if target.Token == "" {
			return TargetConfig{}, fmt.Errorf("token is required")
		}
		// The credential shapes never mix on one target: a stray
		// provider would silently flip 401 semantics from terminal to
		// retryable (client.go infers appAuth from its presence), so a
		// static-credential target carrying one fails closed here.
		if target.TokenProvider != nil {
			return TargetConfig{}, fmt.Errorf("token_provider must be empty when auth_mode is %q", target.AuthMode)
		}
		if target.GitHubAppID != "" || target.GitHubAppInstallationID != "" || target.GitHubAppPrivateKey != "" {
			return TargetConfig{}, fmt.Errorf("github_app credentials must be empty when auth_mode is %q", target.AuthMode)
		}
	case AuthModeGitHubApp:
		if target.Token != "" {
			return TargetConfig{}, fmt.Errorf("token must be empty when auth_mode is %q", AuthModeGitHubApp)
		}
		if target.GitHubAppID == "" {
			return TargetConfig{}, fmt.Errorf("github_app_id is required when auth_mode is %q", AuthModeGitHubApp)
		}
		if target.GitHubAppInstallationID == "" {
			return TargetConfig{}, fmt.Errorf("github_app_installation_id is required when auth_mode is %q", AuthModeGitHubApp)
		}
		if target.GitHubAppPrivateKey == "" {
			return TargetConfig{}, fmt.Errorf("github_app_private_key is required when auth_mode is %q", AuthModeGitHubApp)
		}
		if target.TokenProvider == nil {
			return TargetConfig{}, fmt.Errorf("token_provider is required when auth_mode is %q", AuthModeGitHubApp)
		}
	default:
		return TargetConfig{}, fmt.Errorf("unsupported security alert auth_mode %q", target.AuthMode)
	}
	switch target.Scope {
	case TargetScopeRepository:
		if target.Organization != "" {
			return TargetConfig{}, fmt.Errorf("organization must be empty for repository scope")
		}
		if target.Repository == "" {
			return TargetConfig{}, fmt.Errorf("repository must be owner/name")
		}
		if len(target.AllowedRepositories) == 0 {
			return TargetConfig{}, fmt.Errorf("allowed_repositories is required")
		}
		if !repositoryAllowed(target.Repository, target.AllowedRepositories) {
			return TargetConfig{}, fmt.Errorf("repository must be listed in allowed_repositories")
		}
	case TargetScopeOrganization:
		if target.Organization == "" {
			return TargetConfig{}, fmt.Errorf("organization is required for org scope")
		}
		if target.Repository != "" {
			return TargetConfig{}, fmt.Errorf("repository must be empty for org scope")
		}
		if len(target.AllowedRepositories) == 0 && !target.EnumerateOrgRepositories {
			return TargetConfig{}, fmt.Errorf("allowed_repositories is required for org scope")
		}
	default:
		return TargetConfig{}, fmt.Errorf("unsupported security alert scope %q", target.Scope)
	}
	if target.RepositoryAlertLimit < 0 || target.RepositoryAlertLimit > 100 {
		return TargetConfig{}, fmt.Errorf("repository_alert_limit must be between 0 and 100")
	}
	if target.MaxPages <= 0 {
		target.MaxPages = defaultRepositoryAlertMaxPages
	}
	if target.MaxPages > 100 {
		return TargetConfig{}, fmt.Errorf("max_pages must be between 1 and 100")
	}
	if target.MaxFanoutRepositories < 0 || target.MaxFanoutRepositories > maxFanoutRepositoriesLimit {
		return TargetConfig{}, fmt.Errorf("max_fanout_repositories must be between 0 and %d", maxFanoutRepositoriesLimit)
	}
	states, err := NormalizeDependabotStates(target.DependabotStates)
	if err != nil {
		return TargetConfig{}, fmt.Errorf("dependabot_states: %w", err)
	}
	target.DependabotStates = states
	if target.FanoutRotation == 0 {
		target.FanoutRotation = defaultFanoutRotation
	}
	if target.FanoutRotation < minFanoutRotation || target.FanoutRotation > maxFanoutRotation {
		return TargetConfig{}, fmt.Errorf("fanout_rotation must be between %s and %s", minFanoutRotation, maxFanoutRotation)
	}
	if target.APIBaseURL != "" {
		if _, err := transport.ParseBaseURL("github dependabot", target.APIBaseURL); err != nil {
			return TargetConfig{}, fmt.Errorf("api_base_url is invalid")
		}
	}
	return target, nil
}

// organizationAlertScopeID derives the canonical per-repository security
// alert scope ID from an organization alert's repository object. It returns
// "" when the repository cannot be resolved.
func organizationAlertScopeID(alert GitHubDependabotAlert) string {
	fullName := normalizeOrganizationAlertRepositoryFullName(alert)
	if fullName == "" {
		return ""
	}
	return "security-alert:github:" + fullName
}

// organizationAlertFullName returns the normalized "owner/repo" full name
// for an organization alert. Used for allowlist filtering.
func organizationAlertFullName(alert GitHubDependabotAlert) string {
	return normalizeOrganizationAlertRepositoryFullName(alert)
}

// organizationAlertRepositoryName returns the short repository name for an
// organization alert, used to populate the repository_name payload field
// that the per-repository path leaves for the host to derive.
func organizationAlertRepositoryName(alert GitHubDependabotAlert) string {
	return repositoryObjectName(alert.Repository)
}

// repositoryObjectName returns the short repository name of a provider
// repository object, or "" when it cannot be resolved.
func repositoryObjectName(repository GitHubDependabotRepository) string {
	if name := strings.TrimSpace(repository.Name); name != "" {
		return name
	}
	fullName := normalizeRepositoryObjectFullName(repository)
	if slash := strings.LastIndex(fullName, "/"); slash >= 0 && slash+1 < len(fullName) {
		return fullName[slash+1:]
	}
	return ""
}

func normalizeOrganizationAlertRepositoryFullName(alert GitHubDependabotAlert) string {
	return normalizeRepositoryObjectFullName(alert.Repository)
}

// normalizeRepositoryObjectFullName returns the lowercase "owner/repo" of a
// provider repository object, or "" when it cannot be resolved.
func normalizeRepositoryObjectFullName(repository GitHubDependabotRepository) string {
	fullName := strings.ToLower(strings.Trim(strings.TrimSpace(repository.FullName), "/"))
	if fullName != "" {
		if strings.Count(fullName, "/") == 1 {
			return fullName
		}
		return ""
	}
	owner := strings.ToLower(strings.TrimSpace(repository.Owner.Login))
	name := strings.ToLower(strings.TrimSpace(repository.Name))
	if owner == "" || name == "" {
		return ""
	}
	return owner + "/" + name
}

// fanoutRepositoryObject builds the repository object stamped onto a
// per-repository fan-out alert from the normalized allowlist entry, because
// the per-repository endpoint returns no repository object. repository_id
// is lowercase on both paths, so stable keys match.
func fanoutRepositoryObject(repository string) GitHubDependabotRepository {
	owner, name, _ := strings.Cut(repository, "/")
	return GitHubDependabotRepository{
		FullName: repository,
		Name:     name,
		Owner:    GitHubDependabotRepositoryOwner{Login: owner},
	}
}

// normalizeRepository normalizes one owner/name repository slug for config
// comparison. It lowercases and strips a .git suffix; anything else shaped
// is left for validation to reject.
func normalizeRepository(repository string) string {
	parts := strings.Split(strings.Trim(strings.TrimSpace(repository), "/"), "/")
	if len(parts) != 2 {
		return strings.ToLower(strings.TrimSpace(repository))
	}
	owner := strings.ToLower(strings.TrimSpace(parts[0]))
	repo := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parts[1]), ".git"))
	if owner == "" || repo == "" {
		return ""
	}
	return owner + "/" + repo
}

func normalizeOrganization(organization string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(organization), "/"))
}

func cleanRepositories(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if normalized := normalizeRepositoryFullName(value); normalized != "" {
			out = append(out, normalized)
		}
	}
	return out
}

func repositoryAllowed(repository string, allowed []string) bool {
	repository = normalizeRepositoryFullName(repository)
	if repository == "" {
		return false
	}
	return slices.Contains(allowed, repository)
}

func readOperation(target TargetConfig) string {
	if target.IsOrganizationScope() {
		return dependabotOrganizationAlertsOperation
	}
	return dependabotRepositoryAlertsOperation
}

func safeSourceURI(raw string) string {
	return sanitizeURL(raw)
}

// targetSetHash hashes the canonical repository set the target collects:
// the repository of a repository target, or the organization's allowlisted
// repositories of an organization target. The JSON array is sorted and
// deduplicated, so equal sets hash equal; the freshness digest carries it so
// an allowlist change commits a new generation instead of being skipped as
// unchanged.
func targetSetHash(target TargetConfig) string {
	var slugs []string
	if target.IsOrganizationScope() {
		slugs = organizationFanoutRepositories(target)
	} else {
		slugs = []string{target.Repository}
	}
	return hashRepositorySet(slugs)
}

// targetSetHashFor hashes the canonical repository set one collection
// covers. In allowlist-free org mode the static allowlist is empty, so the
// discovered set (the fan-out outcomes, or the window repositories when the
// read never fanned out) is hashed instead: a repository joining or leaving
// the organization commits a new generation instead of being skipped as
// unchanged.
func targetSetHashFor(target TargetConfig, collection alertCollection) string {
	if target.IsOrganizationScope() && target.EnumerateOrgRepositories {
		var slugs []string
		for repository := range collection.fanoutOutcomes {
			slugs = append(slugs, repository)
		}
		if len(slugs) == 0 {
			seen := make(map[string]struct{})
			for _, alert := range collection.alerts {
				if repository := normalizeOrganizationAlertRepositoryFullName(alert); repository != "" {
					if _, ok := seen[repository]; !ok {
						seen[repository] = struct{}{}
						slugs = append(slugs, repository)
					}
				}
			}
		}
		if len(slugs) > 0 {
			return hashRepositorySet(slugs)
		}
	}
	return targetSetHash(target)
}

// hashRepositorySet hashes one canonical repository set: the slug slice is
// sorted and deduplicated, so equal sets hash equal.
func hashRepositorySet(slugs []string) string {
	canonical := make([]string, 0, len(slugs))
	for _, slug := range slugs {
		if slug = strings.TrimSpace(slug); slug != "" {
			canonical = append(canonical, slug)
		}
	}
	sort.Strings(canonical)
	canonical = slices.Compact(canonical)
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return ""
	}
	if string(encoded) == "null" {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func securityAlertFreshnessInputFor(target TargetConfig, collection alertCollection) securityAlertFreshnessInput {
	return securityAlertFreshnessInput{
		alerts:             collection.alerts,
		pagesFetched:       collection.pagesFetched,
		truncated:          collection.anyTruncated(),
		fanoutOutcomes:     collection.fanoutOutcomes,
		targetSetHash:      targetSetHashFor(target, collection),
		orgWindowTruncated: collection.orgWindowTruncated,
		stateFilter:        collection.stateFilter,
		scanning:           scanningFreshness(target, collection.scanning, collection.warnings),
	}
}

// anyTruncated reports whether Dependabot or any enabled scanning surface
// remained truncated after fan-out. Keeping alertCollection.truncated
// Dependabot-owned prevents a partial scanning surface from re-triggering
// Dependabot's pre-fanout page-limit reason in incompleteReasonSet.
func (c alertCollection) anyTruncated() bool {
	return c.truncated || c.scanning.truncated()
}

// incompleteReasonSet collects the distinct incomplete reasons across the
// collection for the warning status count.
func (c alertCollection) incompleteReasonSet() []string {
	seen := map[string]struct{}{}
	var out []string
	if c.truncated && c.coverage.truncated {
		for _, reason := range c.coverage.incompleteReasons() {
			if _, ok := seen[reason]; !ok {
				seen[reason] = struct{}{}
				out = append(out, reason)
			}
		}
	}
	if c.truncated && c.orgWindowTruncated {
		if _, ok := seen[orgWindowTruncatedReason]; !ok {
			seen[orgWindowTruncatedReason] = struct{}{}
			out = append(out, orgWindowTruncatedReason)
		}
	}
	for _, outcome := range c.fanoutOutcomes {
		if reason := fanoutOutcomeReason(outcome); reason != "" {
			if _, ok := seen[reason]; !ok {
				seen[reason] = struct{}{}
				out = append(out, reason)
			}
		}
	}
	for _, reason := range c.scanning.incompleteReasons() {
		if _, ok := seen[reason]; !ok {
			seen[reason] = struct{}{}
			out = append(out, reason)
		}
	}
	sort.Strings(out)
	return out
}
