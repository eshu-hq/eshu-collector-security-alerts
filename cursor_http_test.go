// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// githubFake is one Dependabot repository listing served over HTTP. Pages and
// the validator can change between claims; it records every If-None-Match.
type githubFake struct {
	mu         sync.Mutex
	pages      []string
	etag       string
	conditionS int // status answered to a request that carries If-None-Match
	sent       []string
	server     *httptest.Server
}

func newGithubFake(t *testing.T) *githubFake {
	t.Helper()
	fake := &githubFake{}
	fake.server = httptest.NewServer(http.HandlerFunc(fake.serve))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *githubFake) set(etag string, pages ...[]securityalert.GitHubDependabotAlert) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.etag = etag
	f.pages = f.pages[:0]
	for _, page := range pages {
		raw, _ := json.Marshal(page)
		f.pages = append(f.pages, string(raw))
	}
}

func (f *githubFake) validators() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

func (f *githubFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	match := r.Header.Get("If-None-Match")
	f.sent = append(f.sent, match)
	if f.conditionS != 0 && match != "" {
		w.WriteHeader(f.conditionS)
		return
	}
	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		_, _ = fmt.Sscan(raw, &page)
	}
	if page == 1 && f.etag != "" {
		if match == f.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", f.etag)
	}
	if page < len(f.pages) {
		next := *r.URL
		query := next.Query()
		query.Set("page", fmt.Sprint(page+1))
		next.RawQuery = query.Encode()
		w.Header().Add("Link", fmt.Sprintf("<http://%s%s>; rel=\"next\"", r.Host, next.RequestURI()))
	}
	_, _ = w.Write([]byte(f.pages[page-1]))
}

func alerts(items ...securityalert.GitHubDependabotAlert) []securityalert.GitHubDependabotAlert {
	return items
}

// runHTTPClaim serves one claim through the production client against fake.
func runHTTPClaim(t *testing.T, fake *githubFake, hostCursor any) cursorOutcome {
	t.Helper()

	target := hostMintedTarget()
	target["api_base_url"] = fake.server.URL
	target["repository_alert_limit"] = float64(3)
	target["max_pages"] = float64(4)
	config := hostMintedConfig(target, "host-minted-token", hostMintedScope)
	if hostCursor != nil {
		config[scopecursor.HostConfigKey] = hostCursor
	}
	var log bytes.Buffer
	handler := Handler{
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return cursorNow },
		Log:    &log,
	}
	claim := testClaim()
	claim.Deadline = cursorNow.Add(time.Hour)
	result, update := handler.HandleWithCursor(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          config,
	})
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
	if _, err := scopecursor.MarshalResult(result, update); err != nil {
		t.Fatalf("MarshalResult() refused the emitted cursor: %v", err)
	}
	return cursorOutcome{result: result, update: update, log: log.String()}
}

func TestSinglePageSecondClaimIsUnchangedByHTTP304(t *testing.T) {
	t.Parallel()

	fake := newGithubFake(t)
	fake.set(`W/"v1"`, alerts(alertNumbered(1, "open"), alertNumbered(2, "open")))

	first := runHTTPClaim(t, fake, nil)
	if first.result.State != sdk.ResultComplete || len(first.result.Facts) != 2 {
		t.Fatalf("first = %s with %d facts, want a full complete emission", first.result.State, len(first.result.Facts))
	}
	if first.update == nil || first.update.ETag == "" || first.update.Metadata["etag_digest"] != first.update.CursorValue {
		t.Fatalf("first update = %+v, want validators bound to the digest", first.update)
	}

	second := runHTTPClaim(t, fake, hostCursorOf(first.update, cursorNow))

	if second.result.State != sdk.ResultUnchanged || len(second.result.Facts) != 0 {
		t.Fatalf("second = %s with %d facts, want unchanged with 0", second.result.State, len(second.result.Facts))
	}
	if sent := fake.validators(); len(sent) != 2 || sent[0] != "" || sent[1] != `W/"v1"` {
		t.Fatalf("If-None-Match sent = %q, want [\"\" W/\"v1\"]", sent)
	}
	if second.update == nil || second.update.CursorValue != first.update.CursorValue ||
		second.update.ETag != first.update.ETag ||
		second.update.Metadata["full_at"] != first.update.Metadata["full_at"] {
		t.Fatalf("second update = %+v, want the stored cursor preserved byte for byte", second.update)
	}
	if !strings.Contains(second.log, `"reason":"etag"`) {
		t.Fatalf("stderr = %q, want an unchanged decision with reason etag", second.log)
	}
}

// TestSinglePageChangedContentUnderNewETagEmitsFull proves a 200 with a new
// validator and a changed alert state is a full emission and advance.
func TestSinglePageChangedContentUnderNewETagEmitsFull(t *testing.T) {
	t.Parallel()

	fake := newGithubFake(t)
	fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
	first := runHTTPClaim(t, fake, nil)

	fake.set(`W/"v2"`, alerts(alertNumbered(1, "dismissed")))
	second := runHTTPClaim(t, fake, hostCursorOf(first.update, cursorNow))

	if second.result.State != sdk.ResultComplete || len(second.result.Facts) != 1 {
		t.Fatalf("second = %s with %d facts, want a full emission", second.result.State, len(second.result.Facts))
	}
	if second.update.CursorValue == first.update.CursorValue || !strings.Contains(second.update.ETag, "v2") {
		t.Fatalf("second update = %+v, want the new digest and the new validator", second.update)
	}
}

// TestSameContentUnderNewETagIsUnchangedByDigestWithFreshValidator proves the
// Class D fallback: a 200 whose body digest equals the cursor is unchanged,
// and the refreshed validator replaces the stale one.
func TestSameContentUnderNewETagIsUnchangedByDigestWithFreshValidator(t *testing.T) {
	t.Parallel()

	fake := newGithubFake(t)
	fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
	first := runHTTPClaim(t, fake, nil)

	fake.set(`W/"v2"`, alerts(alertNumbered(1, "open")))
	second := runHTTPClaim(t, fake, hostCursorOf(first.update, cursorNow))

	if second.result.State != sdk.ResultUnchanged || len(second.result.Facts) != 0 {
		t.Fatalf("second = %s with %d facts, want unchanged with 0", second.result.State, len(second.result.Facts))
	}
	if !strings.Contains(second.update.ETag, "v2") || second.update.Metadata["etag_digest"] != second.update.CursorValue {
		t.Fatalf("second update = %+v, want the refreshed validator bound to the digest", second.update)
	}
	if !strings.Contains(second.log, `"reason":"digest"`) {
		t.Fatalf("stderr = %q, want an unchanged decision with reason digest", second.log)
	}
}

// TestMultiPageScopeIsNeverConfirmedByFirstPageETag proves the multi-page
// guard end to end: the first claim stores no validator, the next claim sends
// no If-None-Match, and a dismissal on the later page forces a full emission
// even though page one is byte-identical.
func TestMultiPageScopeIsNeverConfirmedByFirstPageETag(t *testing.T) {
	t.Parallel()

	fake := newGithubFake(t)
	pageOne := alerts(alertNumbered(1, "open"), alertNumbered(2, "open"), alertNumbered(3, "open"))
	fake.set(`W/"page-one"`, pageOne, alerts(alertNumbered(4, "open")))

	first := runHTTPClaim(t, fake, nil)
	if first.result.State != sdk.ResultComplete || len(first.result.Facts) != 4 {
		t.Fatalf("first = %s with %d facts, want all 4 across both pages", first.result.State, len(first.result.Facts))
	}
	if first.update == nil || first.update.ETag != "" || first.update.Metadata["etag_digest"] != "" {
		t.Fatalf("first update = %+v, want no validator for a multi-page scope", first.update)
	}

	// Page one is unchanged (same ETag); the dismissal is on page two.
	fake.set(`W/"page-one"`, pageOne, alerts(alertNumbered(4, "dismissed")))
	second := runHTTPClaim(t, fake, hostCursorOf(first.update, cursorNow))

	if second.result.State != sdk.ResultComplete || len(second.result.Facts) != 4 {
		t.Fatalf("second = %s with %d facts, want a full emission", second.result.State, len(second.result.Facts))
	}
	if second.update.CursorValue == first.update.CursorValue {
		t.Fatal("cursor did not advance past a page-two dismissal")
	}
	for _, sent := range fake.validators() {
		if sent != "" {
			t.Fatalf("If-None-Match %q was sent for a multi-page scope", sent)
		}
	}
}

// TestUnboundOrExpiredValidatorsAreNeverSent proves validators are only
// replayed under a matching guard, an unexpired backstop, and a binding to the
// stored cursor value.
func TestUnboundOrExpiredValidatorsAreNeverSent(t *testing.T) {
	t.Parallel()

	cases := map[string]func(map[string]any){
		"binding dropped":    func(meta map[string]any) { delete(meta, "etag_digest") },
		"binding to another": func(meta map[string]any) { meta["etag_digest"] = "sha256:other" },
		"guard mismatch":     func(meta map[string]any) { meta[scopecursor.MetaConfigFingerprint] = "stale" },
		"digest version":     func(meta map[string]any) { meta[scopecursor.MetaDigestVersion] = "secalert-cursor-v0" },
		"age cap expired": func(meta map[string]any) {
			meta[scopecursor.MetaFullAt] = cursorNow.Add(-24 * time.Hour).Format(time.RFC3339)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fake := newGithubFake(t)
			fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
			first := runHTTPClaim(t, fake, nil)
			stored := hostCursorOf(first.update, cursorNow)
			mutate(stored["metadata"].(map[string]any))

			second := runHTTPClaim(t, fake, stored)

			if second.result.State == sdk.ResultUnchanged && name == "age cap expired" {
				t.Fatalf("an expired backstop confirmed the cursor: %s", second.log)
			}
			for _, sent := range fake.validators()[1:] {
				if sent != "" {
					t.Fatalf("If-None-Match %q was sent under %s", sent, name)
				}
			}
		})
	}
}

// TestPreconditionFailedOnConditionalReadFallsBackToFullEmission proves a 412
// on the conditional request completes as a normal full claim.
func TestPreconditionFailedOnConditionalReadFallsBackToFullEmission(t *testing.T) {
	t.Parallel()

	fake := newGithubFake(t)
	fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
	first := runHTTPClaim(t, fake, nil)

	for _, status := range []int{http.StatusGone, http.StatusPreconditionFailed} {
		fake.mu.Lock()
		fake.conditionS = status
		fake.mu.Unlock()
		out := runHTTPClaim(t, fake, hostCursorOf(first.update, cursorNow))
		if out.result.State == sdk.ResultRetryable || out.result.State == sdk.ResultTerminal {
			t.Fatalf("status %d failed the claim as %s, want a safe fallback", status, out.result.State)
		}
		if len(out.result.Facts) == 0 && out.result.State != sdk.ResultUnchanged {
			t.Fatalf("status %d fallback = %s with no facts", status, out.result.State)
		}
	}
}

// TestConditionalServerErrorStaysRetryableWithoutCursor proves a 5xx on the
// conditional read is a normal retryable failure and carries no cursor.
func TestConditionalServerErrorStaysRetryableWithoutCursor(t *testing.T) {
	t.Parallel()

	fake := newGithubFake(t)
	fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
	first := runHTTPClaim(t, fake, nil)
	fake.mu.Lock()
	fake.conditionS = http.StatusInternalServerError
	fake.mu.Unlock()

	out := runHTTPClaim(t, fake, hostCursorOf(first.update, cursorNow))

	if out.result.State != sdk.ResultRetryable || out.update != nil {
		t.Fatalf("result = %s update %+v, want retryable with no cursor", out.result.State, out.update)
	}
}
