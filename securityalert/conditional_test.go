// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeListing is one GitHub listing endpoint: its pages, its validator, and a
// record of the If-None-Match values it was sent.
type fakeListing struct {
	mu          sync.Mutex
	etag        string
	pages       []string // JSON bodies, one per page
	status      int      // when non-zero, every request answers this status
	statusOnIfM int      // when non-zero, a conditional request answers this status
	sent        []string
	hits        int
}

func (l *fakeListing) serve(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits++
	match := r.Header.Get("If-None-Match")
	l.sent = append(l.sent, match)
	if l.statusOnIfM != 0 && match != "" {
		w.WriteHeader(l.statusOnIfM)
		return
	}
	if l.status != 0 {
		w.WriteHeader(l.status)
		return
	}
	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		_, _ = fmt.Sscan(raw, &page)
	}
	if page == 1 && l.etag != "" {
		if match == l.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", l.etag)
	}
	if page < len(l.pages) {
		next := *r.URL
		query := next.Query()
		query.Set("page", fmt.Sprint(page+1))
		next.RawQuery = query.Encode()
		w.Header().Add("Link", fmt.Sprintf("<http://%s%s>; rel=\"next\"", r.Host, next.RequestURI()))
	}
	_, _ = w.Write([]byte(l.pages[page-1]))
}

func (l *fakeListing) sentValidators() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.sent...)
}

// fakeGitHub routes the repository listings the producer reads.
type fakeGitHub struct {
	dependabot *fakeListing
	code       *fakeListing
	secret     *fakeListing
}

func (g *fakeGitHub) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	if g.dependabot != nil {
		mux.HandleFunc("/repos/example-org/example-repo/dependabot/alerts", g.dependabot.serve)
	}
	if g.code != nil {
		mux.HandleFunc("/repos/example-org/example-repo/code-scanning/alerts", g.code.serve)
	}
	if g.secret != nil {
		mux.HandleFunc("/repos/example-org/example-repo/secret-scanning/alerts", g.secret.serve)
	}
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func conditionalTarget(baseURL string, code, secret bool) TargetConfig {
	return TargetConfig{
		Provider:             ProviderGitHubDependabot,
		ScopeID:              "security-alert:github:example-org/example-repo",
		Repository:           "example-org/example-repo",
		Token:                "token-value",
		AuthMode:             AuthModeTokenEnv,
		AllowedRepositories:  []string{"example-org/example-repo"},
		APIBaseURL:           baseURL,
		RepositoryAlertLimit: 3,
		MaxPages:             4,
		CodeScanningAlerts:   code,
		SecretScanningAlerts: secret,
	}
}

func conditionalSource(t *testing.T, target TargetConfig) *ClaimedSource {
	t.Helper()
	source, err := NewClaimedSource(SourceConfig{CollectorInstanceID: "security-alert-primary", Targets: []TargetConfig{target}})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	return source
}

func alertPage(numbers ...int) string {
	items := make([]string, 0, len(numbers))
	for _, number := range numbers {
		items = append(items, strings.Trim(testAlertJSON(number, "open"), "[]"))
	}
	return "[" + strings.Join(items, ",") + "]"
}

const (
	emptyPage    = "[]"
	etagOne      = `W/"etag-one"`
	etagTwo      = `W/"etag-two"`
	opRepoAlerts = dependabotRepositoryAlertsOperation
)

// TestCollectSinglePageRecordsETagAndSecondClaimGets304 proves the Class A
// path: a single complete page yields a validator, and a 304 on the next
// conditional claim reports not-modified with no facts.
func TestCollectSinglePageRecordsETagAndSecondClaimGets304(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{etag: etagOne, pages: []string{alertPage(1, 2)}}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	first, err := source.CollectConditional(context.Background(), collectTestClaim(), nil)
	if err != nil {
		t.Fatalf("first CollectConditional() error = %v", err)
	}
	if first.NotModified || len(first.Result.Facts) != 2 {
		t.Fatalf("first = notModified %v facts %d, want a full 2-fact read", first.NotModified, len(first.Result.Facts))
	}
	if got := first.ETags[opRepoAlerts]; got != etagOne || len(first.ETags) != 1 {
		t.Fatalf("ETags = %v, want {%s: %s}", first.ETags, opRepoAlerts, etagOne)
	}

	second, err := source.CollectConditional(context.Background(), collectTestClaim(), first.ETags)
	if err != nil {
		t.Fatalf("second CollectConditional() error = %v", err)
	}
	if !second.NotModified || len(second.Result.Facts) != 0 {
		t.Fatalf("second = notModified %v facts %d, want a 304 not-modified with no facts", second.NotModified, len(second.Result.Facts))
	}
	if sent := listing.sentValidators(); len(sent) != 2 || sent[0] != "" || sent[1] != etagOne {
		t.Fatalf("If-None-Match sent = %q, want [\"\" %q]", sent, etagOne)
	}
}

// TestCollectChangedETagReadsFullAndRefreshesValidator proves a 200 under a
// stale validator is a full read carrying the new validator.
func TestCollectChangedETagReadsFullAndRefreshesValidator(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{etag: etagTwo, pages: []string{alertPage(1)}}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), map[string]string{opRepoAlerts: etagOne})
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if got.NotModified || len(got.Result.Facts) != 1 {
		t.Fatalf("got notModified %v facts %d, want a full 1-fact read", got.NotModified, len(got.Result.Facts))
	}
	if got.ETags[opRepoAlerts] != etagTwo {
		t.Fatalf("ETags = %v, want refreshed %s", got.ETags, etagTwo)
	}
}

// TestCollectMultiPageNeverStoresFirstPageETag proves a first-page validator
// never stands for a multi-page scope: the second page can hold a dismissal.
func TestCollectMultiPageNeverStoresFirstPageETag(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{etag: etagOne, pages: []string{alertPage(1, 2, 3), alertPage(4)}}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), nil)
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if len(got.Result.Facts) != 4 {
		t.Fatalf("facts = %d, want all 4 across both pages", len(got.Result.Facts))
	}
	if got.ETags != nil {
		t.Fatalf("ETags = %v, want none for a multi-page scope", got.ETags)
	}
}

// TestCollectShortFirstPageWithNextLinkIsNotEligible proves the next link, not
// the item count alone, rules out a validator: a short page that still links
// onward is a multi-page scope.
func TestCollectShortFirstPageWithNextLinkIsNotEligible(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{etag: etagOne, pages: []string{alertPage(1, 2), alertPage(3)}}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), nil)
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if len(got.Result.Facts) != 3 || got.ETags != nil {
		t.Fatalf("facts = %d ETags = %v, want 3 facts and no validator", len(got.Result.Facts), got.ETags)
	}
}

// TestCollectFullSinglePageIsNotEligible proves a page filled to the bound
// stores no validator, because a further alert could sit on a next page.
func TestCollectFullSinglePageIsNotEligible(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{etag: etagOne, pages: []string{alertPage(1, 2, 3)}} // limit is 3
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), nil)
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if got.ETags != nil {
		t.Fatalf("ETags = %v, want none for a page filled to the bound", got.ETags)
	}
}

// TestCollectProviderWithoutETagStoresNone proves a 200 with no validator
// header cannot be conditionally confirmed.
func TestCollectProviderWithoutETagStoresNone(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{pages: []string{alertPage(1)}}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), nil)
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if got.ETags != nil {
		t.Fatalf("ETags = %v, want none without a validator header", got.ETags)
	}
}

// TestCollectAllEnabledFamiliesMust304 proves a 304 on Dependabot alone is
// not enough when code scanning changed: the whole target is re-read without
// validators and returns a full collection.
func TestCollectAllEnabledFamiliesMust304(t *testing.T) {
	t.Parallel()

	github := &fakeGitHub{
		dependabot: &fakeListing{etag: etagOne, pages: []string{alertPage(1)}},
		code:       &fakeListing{etag: `W/"code-new"`, pages: []string{emptyPage}},
	}
	source := conditionalSource(t, conditionalTarget(github.server(t).URL, true, false))
	prior := map[string]string{opRepoAlerts: etagOne, codeScanningRepositoryAlertsOperation: `W/"code-old"`}

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), prior)
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if got.NotModified {
		t.Fatal("NotModified = true with a changed code scanning family")
	}
	if len(got.Result.Facts) == 0 {
		t.Fatal("full re-read returned no facts; the 304 family body must be fetched unconditionally")
	}
	if sent := github.dependabot.sentValidators(); len(sent) != 2 || sent[0] != etagOne || sent[1] != "" {
		t.Fatalf("dependabot If-None-Match sent = %q, want the conditional probe then an unconditional re-read", sent)
	}
	if got.ETags[opRepoAlerts] != etagOne || got.ETags[codeScanningRepositoryAlertsOperation] != `W/"code-new"` {
		t.Fatalf("ETags = %v, want both families' fresh validators", got.ETags)
	}
}

// TestCollectAllFamilies304ReportsNotModified proves a 304 from every enabled
// family reports not-modified.
func TestCollectAllFamilies304ReportsNotModified(t *testing.T) {
	t.Parallel()

	github := &fakeGitHub{
		dependabot: &fakeListing{etag: etagOne, pages: []string{alertPage(1)}},
		code:       &fakeListing{etag: `W/"code"`, pages: []string{emptyPage}},
		secret:     &fakeListing{etag: `W/"secret"`, pages: []string{emptyPage}},
	}
	source := conditionalSource(t, conditionalTarget(github.server(t).URL, true, true))
	prior := map[string]string{
		opRepoAlerts:                            etagOne,
		codeScanningRepositoryAlertsOperation:   `W/"code"`,
		secretScanningRepositoryAlertsOperation: `W/"secret"`,
	}

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), prior)
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if !got.NotModified {
		t.Fatalf("NotModified = false, want true with every family 304")
	}
}

// TestCollectIgnoresPriorThatMissesAnEnabledFamily proves a validator set that
// does not cover every enabled family is never sent.
func TestCollectIgnoresPriorThatMissesAnEnabledFamily(t *testing.T) {
	t.Parallel()

	github := &fakeGitHub{
		dependabot: &fakeListing{etag: etagOne, pages: []string{alertPage(1)}},
		code:       &fakeListing{etag: `W/"code"`, pages: []string{emptyPage}},
	}
	source := conditionalSource(t, conditionalTarget(github.server(t).URL, true, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), map[string]string{opRepoAlerts: etagOne})
	if err != nil {
		t.Fatalf("CollectConditional() error = %v", err)
	}
	if got.NotModified {
		t.Fatal("NotModified = true from an incomplete validator set")
	}
	if sent := github.dependabot.sentValidators(); len(sent) != 1 || sent[0] != "" {
		t.Fatalf("If-None-Match sent = %q, want no validator for an incomplete prior", sent)
	}
}

// TestCollectConditionalPreconditionStatusesFallBackToFullRead proves a 410 or
// 412 on the conditional request falls back to one unconditional read.
func TestCollectConditionalPreconditionStatusesFallBackToFullRead(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusGone, http.StatusPreconditionFailed} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			listing := &fakeListing{etag: etagTwo, pages: []string{alertPage(1)}, statusOnIfM: status}
			source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

			got, err := source.CollectConditional(context.Background(), collectTestClaim(), map[string]string{opRepoAlerts: etagOne})
			if err != nil {
				t.Fatalf("CollectConditional() error = %v, want a safe unconditional fallback", err)
			}
			if got.NotModified || len(got.Result.Facts) != 1 {
				t.Fatalf("got notModified %v facts %d, want a full 1-fact read", got.NotModified, len(got.Result.Facts))
			}
			if sent := listing.sentValidators(); len(sent) != 2 || sent[0] != etagOne || sent[1] != "" {
				t.Fatalf("If-None-Match sent = %q, want the validator then an unconditional retry", sent)
			}
		})
	}
}

// TestCollectConditionalOtherErrorsStayProviderFailures proves only 410 and
// 412 fall back: a 500 on the conditional request fails the claim as usual,
// without a second request.
func TestCollectConditionalOtherErrorsStayProviderFailures(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{status: http.StatusInternalServerError}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	_, err := source.CollectConditional(context.Background(), collectTestClaim(), map[string]string{opRepoAlerts: etagOne})
	if err == nil {
		t.Fatal("CollectConditional() error = nil, want a provider failure")
	}
	if listing.hits != 1 {
		t.Fatalf("requests = %d, want 1 (no fallback for a 5xx)", listing.hits)
	}
}

// TestUnsolicited304IsAnError proves a 304 to a request that carried no
// validator is never treated as not-modified.
func TestUnsolicited304IsAnError(t *testing.T) {
	t.Parallel()

	listing := &fakeListing{status: http.StatusNotModified}
	source := conditionalSource(t, conditionalTarget((&fakeGitHub{dependabot: listing}).server(t).URL, false, false))

	got, err := source.CollectConditional(context.Background(), collectTestClaim(), nil)
	if err == nil || got.NotModified {
		t.Fatalf("got notModified %v error %v, want a provider failure for an unsolicited 304", got.NotModified, err)
	}
}
