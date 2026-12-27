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
	// notModified reports that the first page answered 304 to the prior
	// If-None-Match validator, so items is empty and the caller holds no
	// body for this endpoint.
	notModified bool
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
	reads := conditionalReadsFrom(ctx)
	for page := 1; page <= maxPages; page++ {
		validator := ""
		if page == 1 {
			validator = reads.priorETag(spec.operation)
		}
		fetched, err := fetchGitHubPage[T](ctx, c, nextURL, token, validator, spec)
		out.rateLimit = fetched.rateLimit
		if err != nil {
			return githubPage[T]{}, err
		}
		if page == 1 {
			reads.observe(spec.operation, readObservation{
				notModified: fetched.notModified,
				etag:        fetched.etag,
				singlePage:  fetched.singlePage(c.repositoryLimit),
			})
		}
		if fetched.notModified {
			out.notModified = true
			out.pagesFetched++
			return out, nil
		}
		if fetched.truncated {
			out.truncated = true
		}
		out.items = append(out.items, fetched.items...)
		out.pagesFetched++
		nextURL = fetched.next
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

// fetchedPage is one decoded listing page plus the response metadata the
// paginator and the conditional-read recorder need.
type fetchedPage[T any] struct {
	items     []T
	rateLimit GitHubRateLimitInfo
	next      string
	truncated bool
	// notModified reports a 304 answer to the If-None-Match validator.
	notModified bool
	// etag is the response ETag validator, empty when the provider sent none.
	etag string
	// rawItems is the item count the provider returned before the per-page
	// bound clamped it.
	rawItems int
}

// singlePage reports whether the page is the whole listing: no next link,
// not clamped, and strictly below the per-page bound, so any added alert
// changes this page's body and therefore its validator.
func (p fetchedPage[T]) singlePage(perPage int) bool {
	return p.next == "" && !p.truncated && !p.notModified && p.rawItems < perPage
}

// fetchGitHubPage reads one listing page. A non-empty ifNoneMatch is sent as
// the If-None-Match validator and a 304 answer returns notModified with no
// body. Failure errors carry the bounded operation token and status, never
// the URL, the credential, or the body.
func fetchGitHubPage[T any](
	ctx context.Context,
	c GitHubDependabotClient,
	endpoint string,
	token string,
	ifNoneMatch string,
	spec githubPageSpec,
) (fetchedPage[T], error) {
	endpoint = strings.TrimSpace(endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fetchedPage[T]{}, GitHubDependabotError{
			Message:   "build github request",
			Operation: spec.operation,
			Cause:     err,
		}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-GitHub-Api-Version", defaultGitHubDependabotVersion)
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fetchedPage[T]{}, GitHubDependabotError{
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
	if resp.StatusCode == http.StatusNotModified && ifNoneMatch != "" {
		return fetchedPage[T]{rateLimit: rateLimit, notModified: true}, nil
	}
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
		return fetchedPage[T]{rateLimit: rateLimit}, failure
	}
	var items []T
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		// The decode cause can name a JSON type or offset; it is kept on
		// Cause (never in Error()) so no provider value reaches a log.
		return fetchedPage[T]{rateLimit: rateLimit}, GitHubDependabotError{
			Message:   spec.decodeMessage,
			Operation: spec.operation,
			Cause:     fmt.Errorf("decode listing page: %w", err),
		}
	}
	page := fetchedPage[T]{
		items:     items,
		rateLimit: rateLimit,
		next:      nextGitHubPageURL(endpoint, resp.Header.Get("Link"), spec.pinned),
		etag:      strings.TrimSpace(resp.Header.Get("ETag")),
		rawItems:  len(items),
	}
	// A page larger than the bound drops provider items: the page is
	// truncated, and the paginator carries that onto the result so the
	// host never mistakes the clamped page for a complete read.
	if len(items) > c.repositoryLimit {
		page.items = items[:c.repositoryLimit]
		page.truncated = true
	}
	return page, nil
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
