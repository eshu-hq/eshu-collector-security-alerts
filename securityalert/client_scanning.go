// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"net/url"
	"strings"
)

// Bounded code and secret scanning endpoint tokens. Like the Dependabot
// tokens they name the endpoint shape, never the repository, organization,
// URL, or credential.
const (
	codeScanningRepositoryAlertsOperation     = "list_repo_code_scanning_alerts"
	codeScanningOrganizationAlertsOperation   = "list_org_code_scanning_alerts"
	secretScanningRepositoryAlertsOperation   = "list_repo_secret_scanning_alerts"
	secretScanningOrganizationAlertsOperation = "list_org_secret_scanning_alerts"
)

// codeScanningDisabledPhrases are the lowercase 403 message fragments GitHub
// returns when code scanning (or the Advanced Security license it needs) is
// off for the target. They classify as a disabled surface, not a denied
// credential.
var codeScanningDisabledPhrases = []string{
	"advanced security must be enabled",
	"code scanning is not enabled",
	"code security must be enabled",
}

// secretScanningDisabledPhrases are the lowercase 403 message fragments
// GitHub returns when secret scanning is off for the target.
var secretScanningDisabledPhrases = []string{
	"advanced security must be enabled",
	"secret scanning is disabled",
	"secret scanning is not enabled",
	"secret protection must be enabled",
}

// ScanningAlertClient is the bounded provider surface code and secret
// scanning collection needs. The production GitHub client implements it; a
// target that enables a scanning surface with a client that does not fails
// closed at construction.
type ScanningAlertClient interface {
	ListRepositoryCodeScanningAlertsPages(ctx context.Context, repository string, maxPages int) (GitHubCodeScanningAlertResult, error)
	ListOrganizationCodeScanningAlertsPages(ctx context.Context, organization string, maxPages int) (GitHubCodeScanningAlertResult, error)
	ListRepositorySecretScanningAlertsPages(ctx context.Context, repository string, maxPages int) (GitHubSecretScanningAlertResult, error)
	ListOrganizationSecretScanningAlertsPages(ctx context.Context, organization string, maxPages int) (GitHubSecretScanningAlertResult, error)
}

// ListRepositoryCodeScanningAlertsPages returns bounded code scanning alert
// pages, in every state, for an explicitly allowlisted repository via
// GET /repos/{owner}/{repo}/code-scanning/alerts.
func (c GitHubDependabotClient) ListRepositoryCodeScanningAlertsPages(
	ctx context.Context,
	repository string,
	maxPages int,
) (GitHubCodeScanningAlertResult, error) {
	owner, repo, err := c.allowlistedRepository(repository)
	if err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	firstURL, err := c.githubListingURL(nil, "repos", owner, repo, "code-scanning", "alerts")
	if err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	return c.paginateCodeScanning(ctx, firstURL, maxPages, codeScanningRepositoryAlertsOperation)
}

// ListOrganizationCodeScanningAlertsPages returns bounded code scanning
// alert pages, in every state, for an organization via
// GET /orgs/{org}/code-scanning/alerts. Each alert carries its repository.
func (c GitHubDependabotClient) ListOrganizationCodeScanningAlertsPages(
	ctx context.Context,
	organization string,
	maxPages int,
) (GitHubCodeScanningAlertResult, error) {
	org, err := c.validOrganization(organization)
	if err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	firstURL, err := c.githubListingURL(nil, "orgs", org, "code-scanning", "alerts")
	if err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	return c.paginateCodeScanning(ctx, firstURL, maxPages, codeScanningOrganizationAlertsOperation)
}

// ListRepositorySecretScanningAlertsPages returns bounded secret scanning
// alert metadata pages, in every state, for an explicitly allowlisted
// repository via GET /repos/{owner}/{repo}/secret-scanning/alerts. The
// request pins hide_secret=true on every page so the provider omits the
// literal secret from the response.
func (c GitHubDependabotClient) ListRepositorySecretScanningAlertsPages(
	ctx context.Context,
	repository string,
	maxPages int,
) (GitHubSecretScanningAlertResult, error) {
	owner, repo, err := c.allowlistedRepository(repository)
	if err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	firstURL, err := c.githubListingURL(secretScanningPinnedQuery(), "repos", owner, repo, "secret-scanning", "alerts")
	if err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	return c.paginateSecretScanning(ctx, firstURL, maxPages, secretScanningRepositoryAlertsOperation)
}

// ListOrganizationSecretScanningAlertsPages returns bounded secret scanning
// alert metadata pages, in every state, for an organization via
// GET /orgs/{org}/secret-scanning/alerts, with hide_secret=true pinned.
func (c GitHubDependabotClient) ListOrganizationSecretScanningAlertsPages(
	ctx context.Context,
	organization string,
	maxPages int,
) (GitHubSecretScanningAlertResult, error) {
	org, err := c.validOrganization(organization)
	if err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	firstURL, err := c.githubListingURL(secretScanningPinnedQuery(), "orgs", org, "secret-scanning", "alerts")
	if err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	return c.paginateSecretScanning(ctx, firstURL, maxPages, secretScanningOrganizationAlertsOperation)
}

func (c GitHubDependabotClient) paginateCodeScanning(
	ctx context.Context,
	firstURL string,
	maxPages int,
	operation string,
) (GitHubCodeScanningAlertResult, error) {
	page, err := paginateGitHub[GitHubCodeScanningAlert](ctx, c, firstURL, maxPages, githubPageSpec{
		operation:       operation,
		fetchMessage:    "fetch github code scanning alerts",
		decodeMessage:   "decode github code scanning alerts",
		disabledPhrases: codeScanningDisabledPhrases,
	})
	if err != nil {
		return GitHubCodeScanningAlertResult{}, err
	}
	return GitHubCodeScanningAlertResult{Alerts: page.items, PagesFetched: page.pagesFetched, Truncated: page.truncated}, nil
}

func (c GitHubDependabotClient) paginateSecretScanning(
	ctx context.Context,
	firstURL string,
	maxPages int,
	operation string,
) (GitHubSecretScanningAlertResult, error) {
	page, err := paginateGitHub[GitHubSecretScanningAlert](ctx, c, firstURL, maxPages, githubPageSpec{
		operation:       operation,
		fetchMessage:    "fetch github secret scanning alerts",
		decodeMessage:   "decode github secret scanning alerts",
		pinned:          secretScanningPinnedQuery(),
		disabledPhrases: secretScanningDisabledPhrases,
	})
	if err != nil {
		return GitHubSecretScanningAlertResult{}, err
	}
	return GitHubSecretScanningAlertResult{Alerts: page.items, PagesFetched: page.pagesFetched, Truncated: page.truncated}, nil
}

// secretScanningPinnedQuery asks GitHub to omit the literal secret from
// every secret scanning listing page. It is pinned on the first URL and on
// every next link, so a provider-supplied link can never drop it.
func secretScanningPinnedQuery() url.Values {
	return url.Values{"hide_secret": []string{"true"}}
}

// allowlistedRepository applies the same credential, shape, and allowlist
// gates the Dependabot repository read applies, before any HTTP request.
func (c GitHubDependabotClient) allowlistedRepository(repository string) (string, string, error) {
	if c.tokenProvider == nil && c.token == "" {
		return "", "", GitHubDependabotError{Message: "github token is required"}
	}
	repository = normalizeRepositoryFullName(repository)
	if repository == "" {
		return "", "", GitHubDependabotError{Message: "github repository scope must not be blank"}
	}
	if _, ok := c.allowedRepositories[repository]; !ok {
		return "", "", GitHubDependabotError{Message: "github repository is not allowlisted"}
	}
	owner, repo, _ := strings.Cut(repository, "/")
	return owner, repo, nil
}

// validOrganization applies the credential and shape gates of the
// organization read before any HTTP request.
func (c GitHubDependabotClient) validOrganization(organization string) (string, error) {
	if c.tokenProvider == nil && c.token == "" {
		return "", GitHubDependabotError{Message: "github token is required"}
	}
	organization = normalizeOrganizationLogin(organization)
	if organization == "" {
		return "", GitHubDependabotError{Message: "github organization scope must not be blank"}
	}
	return organization, nil
}
