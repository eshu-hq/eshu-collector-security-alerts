// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

// githubPageSpec describes one GitHub listing endpoint shape for the shared
// paginator: the bounded operation token stamped on failures, the bounded
// failure messages, the query parameters pinned on every next link, and the
// 403 message phrases that mark the surface disabled for the target.
type githubPageSpec struct {
	operation       string
	fetchMessage    string
	decodeMessage   string
	pinned          url.Values
	disabledPhrases []string
}

// githubPage is one bounded multi-page listing read.
type githubPage[T any] struct {
	items        []T
	pagesFetched int
	truncated    bool
	rateLimit    GitHubRateLimitInfo
}

// paginateGitHub walks bounded cursor pages of one GitHub listing endpoint.
// A read that stops at maxPages with a next link outstanding, or that the
// per-page or per-call item bound clamped, reports truncated so the caller
// never mistakes bounded evidence for a complete read.
func paginateGitHub[T any](
	ctx context.Context,
	c GitHubDependabotClient,
	firstURL string,
	maxPages int,
	spec githubPageSpec,
) (githubPage[T], error) {
	if maxPages <= 0 {
		maxPages = defaultRepositoryAlertMaxPages
	}
	token, err := c.resolveToken(ctx, spec.operation)
	if err != nil {
		return githubPage[T]{}, err
	}
	var out githubPage[T]
	nextURL := firstURL
	for page := 1; page <= maxPages; page++ {
		items, rateLimit, next, pageTruncated, err := fetchGitHubPage[T](ctx, c, nextURL, token, spec)
		out.rateLimit = rateLimit
		if err != nil {
			return githubPage[T]{}, err
		}
		if pageTruncated {
			out.truncated = true
		}
		out.items = append(out.items, items...)
		out.pagesFetched++
		nextURL = next
		if nextURL == "" {
			break
		}
		if page == maxPages {
			out.truncated = true
		}
	}
	if len(out.items) > c.repositoryLimit*maxPages {
		out.items = out.items[:c.repositoryLimit*maxPages]
		out.truncated = true
	}
	return out, nil
}

// fetchGitHubPage reads one listing page. Failure errors carry the bounded
// operation token and status, never the URL, the credential, or the body.
func fetchGitHubPage[T any](
	ctx context.Context,
	c GitHubDependabotClient,
	endpoint string,
	token string,
	spec githubPageSpec,
) ([]T, GitHubRateLimitInfo, string, bool, error) {
	endpoint = strings.TrimSpace(endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, GitHubRateLimitInfo{}, "", false, GitHubDependabotError{
			Message:   "build github request",
			Operation: spec.operation,
			Cause:     err,
		}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-GitHub-Api-Version", defaultGitHubDependabotVersion)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, GitHubRateLimitInfo{}, "", false, GitHubDependabotError{
			Message:   spec.fetchMessage,
			Operation: spec.operation,
			Cause: transport.HTTPError{
				Provider: ProviderGitHubDependabot,
				Message:  "request failed",
				Cause:    err,
			},
		}
	}
	defer func() { _ = resp.Body.Close() }()
	rateLimit := parseGitHubRateLimit(resp.Header)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		errorBody, bodyComplete := readGitHubErrorBody(resp.Body)
		failure := GitHubDependabotError{
			StatusCode: resp.StatusCode,
			Message:    spec.fetchMessage,
			RateLimit:  rateLimit,
			Operation:  spec.operation,
			Cause: transport.HTTPError{
				Provider:   ProviderGitHubDependabot,
				StatusCode: resp.StatusCode,
				Message:    http.StatusText(resp.StatusCode),
				RetryAfter: rateLimit.RetryAfter,
			},
		}
		failure.markAlertsDisabled(errorBody, bodyComplete, spec.disabledPhrases)
		// An alert-read 401 under GitHub App auth is an expired hourly
		// installation token, not a revoked credential: it stays retryable
		// so the next claim mints fresh, deliberately unlike the static
		// 401 which denies terminally until the operator rotates the PAT.
		if resp.StatusCode == http.StatusUnauthorized && c.appAuth &&
			failure.FailureClass() == GitHubDependabotFailureAuthDenied {
			failure.FailureClassOverride = GitHubDependabotFailureRetryable
		}
		return nil, rateLimit, "", false, failure
	}
	var items []T
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		// The decode cause can name a JSON type or offset; it is kept on
		// Cause (never in Error()) so no provider value reaches a log.
		return nil, rateLimit, "", false, GitHubDependabotError{
			Message:   spec.decodeMessage,
			Operation: spec.operation,
			Cause:     fmt.Errorf("decode listing page: %w", err),
		}
	}
	next := nextGitHubPageURL(endpoint, resp.Header.Get("Link"), spec.pinned)
	// A page larger than the bound drops provider items: the page is
	// truncated, and the paginator carries that onto the result so the
	// host never mistakes the clamped page for a complete read.
	if len(items) > c.repositoryLimit {
		return items[:c.repositoryLimit], rateLimit, next, true, nil
	}
	return items, rateLimit, next, false, nil
}

// githubListingURL builds one listing URL under the configured base URL from
// already-validated path segments, escaping each segment.
func (c GitHubDependabotClient) githubListingURL(query url.Values, segments ...string) (string, error) {
	parsed, err := transport.ParseBaseURL("github", c.baseURL)
	if err != nil {
		return "", fmt.Errorf("github base_url is invalid")
	}
	path := strings.TrimRight(parsed.Path, "/")
	for _, segment := range segments {
		path += "/" + url.PathEscape(segment)
	}
	parsed.Path = path
	merged := parsed.Query()
	for key, values := range query {
		merged[key] = append([]string(nil), values...)
	}
	merged.Set("per_page", fmt.Sprint(c.repositoryLimit))
	parsed.RawQuery = merged.Encode()
	return parsed.String(), nil
}
