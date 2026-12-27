// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// assertUnconfirmedSentinel verifies that update is the exact explicit
// unconfirmed sentinel advance: cursor_value="security-alerts-unconfirmed",
// hold=false, and etag/serial/watermark_at/metadata all omitted on the wire.
func assertUnconfirmedSentinel(t *testing.T, result sdk.Result, update *scopecursor.Update) {
	t.Helper()

	if update == nil {
		t.Fatal("update = nil, want explicit unconfirmed sentinel advance")
	}
	if update.Hold || update.CursorValue != cursorUnconfirmedSentinel ||
		update.ETag != "" || update.Serial != "" || update.WatermarkAt != "" || len(update.Metadata) != 0 {
		t.Errorf(
			"update = %+v, want cursor_value=%q with hold=false and empty etag/serial/watermark_at/metadata",
			update, cursorUnconfirmedSentinel,
		)
	}
	raw, err := scopecursor.MarshalResult(result, update)
	if err != nil {
		t.Fatalf("MarshalResult() error = %v", err)
	}
	var wire struct {
		Cursor map[string]any `json:"cursor"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("unmarshal wire result: %v", err)
	}
	if len(wire.Cursor) != 1 || wire.Cursor["cursor_value"] != cursorUnconfirmedSentinel {
		t.Errorf("wire cursor = %v, want only cursor_value=%q", wire.Cursor, cursorUnconfirmedSentinel)
	}
}

// applyHostCursorUpdate mirrors core Eshu's cursor store semantics:
//   - nil or hold=true leaves the prior stored cursor row untouched (pinning
//     any prior etag and cursor_value);
//   - hold=false overwrites cursor_value, etag, serial, watermark_at, and
//     metadata with the update's values (clearing omitted fields).
func applyHostCursorUpdate(prior map[string]any, update *scopecursor.Update, at time.Time) map[string]any {
	if update == nil || update.Hold {
		return prior
	}
	return hostCursorOf(update, at)
}

func unsupportedAlert(number int) securityalert.GitHubDependabotAlert {
	alert := alertNumbered(number, "open")
	alert.Dependency.Package.Ecosystem = "actions"
	alert.Dependency.Package.Name = "actions/checkout"
	alert.SecurityVulnerability.Package = alert.Dependency.Package
	return alert
}

// TestCleanDegradedCleanDoesNotStrandGraphOnUnchanged is the arbiter-eshu
// stale-cursor regression proof: Claim 1 (clean A) advances with an ETag and
// digest; Claim 2 commits degraded or partial B (which in Eshu core overwrites
// active_generation_id) and must advance to the unconfirmed sentinel rather
// than holding Claim 1's cursor; Claim 3 (clean A again, same ETag and alert)
// must skip If-None-Match, commit A in full, and never emit ResultUnchanged.
func TestCleanDegradedCleanDoesNotStrandGraphOnUnchanged(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		setupB    func(fake *githubFake)
		wantState sdk.ResultState
	}{
		{
			name: "partial B",
			setupB: func(fake *githubFake) {
				// 5 pages exceeds max_pages=4 in runHTTPClaim, forcing ResultPartial.
				fake.set(
					`W/"v2-partial"`,
					alerts(alertNumbered(1, "open")),
					alerts(alertNumbered(2, "open")),
					alerts(alertNumbered(3, "open")),
					alerts(alertNumbered(4, "open")),
					alerts(alertNumbered(5, "open")),
				)
			},
			wantState: sdk.ResultPartial,
		},
		{
			name: "degraded complete B",
			setupB: func(fake *githubFake) {
				fake.set(`W/"v2-degraded"`, alerts(alertNumbered(1, "open"), unsupportedAlert(9)))
			},
			wantState: sdk.ResultComplete,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := newGithubFake(t)
			fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))

			// Claim 1: clean A advances with ETag and canonical digest.
			claim1 := runHTTPClaim(t, fake, nil)
			if claim1.result.State != sdk.ResultComplete || len(claim1.result.Facts) != 1 {
				t.Fatalf("claim 1 = %s with %d facts, want complete with 1", claim1.result.State, len(claim1.result.Facts))
			}
			if claim1.update == nil || claim1.update.Hold || claim1.update.ETag == "" {
				t.Fatalf("claim 1 update = %+v, want advance with ETag", claim1.update)
			}
			stored := applyHostCursorUpdate(nil, claim1.update, cursorNow)

			// Claim 2: degraded/partial B commits and must overwrite cursor with sentinel.
			tc.setupB(fake)
			claim2 := runHTTPClaim(t, fake, stored)
			if claim2.result.State != tc.wantState {
				t.Fatalf("claim 2 state = %s, want %s", claim2.result.State, tc.wantState)
			}
			if claim2.result.Generation.FreshnessHint == claim1.result.Generation.FreshnessHint {
				t.Fatalf("claim 2 freshness_hint = %q, must not copy claim 1 clean digest", claim2.result.Generation.FreshnessHint)
			}
			assertUnconfirmedSentinel(t, claim2.result, claim2.update)
			stored = applyHostCursorUpdate(stored, claim2.update, cursorNow)

			// Claim 3: clean A returns with the exact same ETag and body as Claim 1.
			fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
			sentBefore := len(fake.validators())
			claim3 := runHTTPClaim(t, fake, stored)

			for _, sent := range fake.validators()[sentBefore:] {
				if sent != "" {
					t.Fatalf("claim 3 sent If-None-Match %q after unconfirmed sentinel, want unconditional fetch", sent)
				}
			}
			if claim3.result.State != sdk.ResultComplete || len(claim3.result.Facts) != 1 {
				t.Fatalf("claim 3 = %s with %d facts, want full complete emission of A (not unchanged)", claim3.result.State, len(claim3.result.Facts))
			}
			if claim3.update == nil || claim3.update.Hold || claim3.update.CursorValue != claim1.update.CursorValue {
				t.Fatalf("claim 3 update = %+v, want clean re-advance to %q", claim3.update, claim1.update.CursorValue)
			}
			decisionOf(t, claim3.log, "miss")
			if !strings.Contains(claim3.log, `"reason":"unconfirmed"`) {
				t.Fatalf("claim 3 stderr = %q, want reason unconfirmed", claim3.log)
			}
		})
	}
}

// TestStoredSentinelNeverMatchesOrSendsETag proves a stored unconfirmed
// sentinel never sends If-None-Match and never collapses to ResultUnchanged:
// both when Claim 3 is also degraded/partial and when the stored sentinel has
// been tampered with valid guard metadata and a matching ETag.
func TestStoredSentinelNeverMatchesOrSendsETag(t *testing.T) {
	t.Parallel()

	t.Run("claim 3 also degraded", func(t *testing.T) {
		t.Parallel()

		fake := newGithubFake(t)
		fake.set(`W/"v2-degraded"`, alerts(alertNumbered(1, "open"), unsupportedAlert(9)))
		sentinel := hostCursorOf(unconfirmedCursor(), cursorNow)

		out := runHTTPClaim(t, fake, sentinel)
		for _, sent := range fake.validators() {
			if sent != "" {
				t.Fatalf("sent If-None-Match %q under unconfirmed sentinel", sent)
			}
		}
		if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
			t.Fatalf("result = %s with %d facts, want degraded complete with 1 fact (not unchanged)", out.result.State, len(out.result.Facts))
		}
		assertUnconfirmedSentinel(t, out.result, out.update)
	})

	t.Run("tampered sentinel with valid metadata and matching etag", func(t *testing.T) {
		t.Parallel()

		fake := newGithubFake(t)
		fake.set(`W/"v1"`, alerts(alertNumbered(1, "open")))
		clean := runHTTPClaim(t, fake, nil)

		// Forge a stored cursor with cursor_value=sentinel plus matching guards,
		// fresh full_at, matching ETag, and etag_digest bound to the sentinel.
		tampered := hostCursorOf(clean.update, cursorNow)
		tampered["cursor_value"] = cursorUnconfirmedSentinel
		tampered["metadata"].(map[string]any)[metaETagDigest] = cursorUnconfirmedSentinel

		sentBefore := len(fake.validators())
		out := runHTTPClaim(t, fake, tampered)

		for _, sent := range fake.validators()[sentBefore:] {
			if sent != "" {
				t.Fatalf("sent If-None-Match %q for tampered unconfirmed sentinel", sent)
			}
		}
		if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
			t.Fatalf("result = %s with %d facts, want full complete emission (not unchanged)", out.result.State, len(out.result.Facts))
		}
		if out.update == nil || out.update.Hold || out.update.CursorValue != clean.update.CursorValue {
			t.Fatalf("update = %+v, want clean advance to %q", out.update, clean.update.CursorValue)
		}
		decisionOf(t, out.log, "miss")
	})
}

// TestDecideCursorDefensiveGuards verifies empty/sentinel hints, stale clean
// freshness_hint clearing on degraded outcomes, and retryable/terminal cursor
// suppression directly at the decideCursor seam.
func TestDecideCursorDefensiveGuards(t *testing.T) {
	t.Parallel()

	cleanDigest := "sha256:" + strings.Repeat("a", 64)
	parsed := settings{
		cursorFound: true,
		cursor: scopecursor.State{
			CursorValue: cleanDigest,
			Metadata:    scopecursor.NewMetadata("fp", cursorDigestVersion, cursorNow, nil),
		},
	}

	t.Run("degraded result matching prior clean digest clears stale freshness_hint", func(t *testing.T) {
		t.Parallel()
		var log bytes.Buffer
		outcome := securityalert.CollectOutcome{
			Result: sdk.Result{
				State:      sdk.ResultComplete,
				Generation: sdk.Generation{FreshnessHint: cleanDigest},
				Statuses:   []sdk.Status{{Class: sdk.StatusWarning, WarningCount: 1}},
			},
		}
		res, upd := (Handler{Log: &log}).decideCursor(outcome, parsed, "fp", cursorNow)
		if res.Generation.FreshnessHint == cleanDigest {
			t.Fatalf("freshness_hint = %q, must not carry prior clean digest on degraded claim", res.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinel(t, res, upd)
		decisionOf(t, log.String(), "advanced")
	})

	t.Run("empty digest emits unconfirmed sentinel", func(t *testing.T) {
		t.Parallel()
		var log bytes.Buffer
		outcome := securityalert.CollectOutcome{
			Result: sdk.Result{State: sdk.ResultComplete},
		}
		res, upd := (Handler{Log: &log}).decideCursor(outcome, parsed, "fp", cursorNow)
		assertUnconfirmedSentinel(t, res, upd)
		decisionOf(t, log.String(), "advanced")
	})

	t.Run("retryable and terminal never emit cursor or decision line", func(t *testing.T) {
		t.Parallel()
		for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal} {
			var log bytes.Buffer
			outcome := securityalert.CollectOutcome{
				Result: sdk.Result{State: state},
			}
			_, upd := (Handler{Log: &log}).decideCursor(outcome, parsed, "fp", cursorNow)
			if upd != nil {
				t.Fatalf("state %s emitted cursor %+v, want nil", state, upd)
			}
			if log.Len() != 0 {
				t.Fatalf("state %s logged %q, want empty", state, log.String())
			}
		}
	})
}

// TestMalformedCursorOnRetryableLogsOnlyIgnoredInvalid verifies that a
// retryable claim with a malformed host_scope_cursor returns no cursor and
// logs only ignored_invalid (no cursor decision line).
func TestMalformedCursorOnRetryableLogsOnlyIgnoredInvalid(t *testing.T) {
	t.Parallel()

	client := scriptedClient{err: securityalert.GitHubDependabotError{StatusCode: 503, Message: "fetch"}}
	out := runCursorClaim(t, client, "not-an-object")

	if out.result.State != sdk.ResultRetryable {
		t.Fatalf("state = %s, want retryable", out.result.State)
	}
	if out.update != nil {
		t.Fatalf("update = %+v, want nil on retryable", out.update)
	}
	decisionOf(t, out.log, "ignored_invalid")
	if strings.Count(out.log, "scope_cursor") != 1 {
		t.Fatalf("stderr = %q, want only ignored_invalid scope_cursor line on retryable claim", out.log)
	}
}
