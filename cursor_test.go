// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// cursorNow is the fixed clock every cursor test runs at.
var cursorNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// scriptedClient serves one canned read, or one error, without a network.
type scriptedClient struct {
	result securityalert.GitHubDependabotAlertResult
	err    error
}

func (s scriptedClient) ListRepositoryAlertsPages(
	context.Context, string, int,
) (securityalert.GitHubDependabotAlertResult, error) {
	return s.result, s.err
}

func (s scriptedClient) ListOrganizationAlertsPages(
	context.Context, string, int,
) (securityalert.GitHubDependabotAlertResult, error) {
	return securityalert.GitHubDependabotAlertResult{}, errOrgScopeUnimplemented
}

// alertNumbered returns the fixture alert under another number so two reads
// can differ by one alert.
func alertNumbered(number int, state string) securityalert.GitHubDependabotAlert {
	alert := fixtureAlert()
	alert.Number = number
	alert.State = state
	if state == "dismissed" {
		alert.DismissedAt = "2026-12-01T00:00:00Z"
	}
	return alert
}

func readOf(pages int, alerts ...securityalert.GitHubDependabotAlert) securityalert.GitHubDependabotAlertResult {
	return securityalert.GitHubDependabotAlertResult{
		Alerts:       alerts,
		PagesFetched: pages,
		ObservedAt:   cursorNow,
	}
}

// cursorOutcome is one claim's emitted result, cursor update, and stderr.
type cursorOutcome struct {
	result sdk.Result
	update *scopecursor.Update
	log    string
}

// runCursorClaim serves one claim at cursorNow with the optional host cursor.
func runCursorClaim(t *testing.T, client securityalert.RepositoryAlertClient, hostCursor any) cursorOutcome {
	t.Helper()

	config := hostMintedConfig(hostMintedTarget(), "host-minted-token", hostMintedScope)
	if hostCursor != nil {
		config[scopecursor.HostConfigKey] = hostCursor
	}
	return runCursorClaimConfig(t, client, config)
}

func runCursorClaimConfig(t *testing.T, client securityalert.RepositoryAlertClient, config map[string]any) cursorOutcome {
	t.Helper()

	var log bytes.Buffer
	handler := Handler{
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return cursorNow },
		ClientFactory: func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
			return client, nil
		},
		Log: &log,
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

// hostCursorOf renders a stored update the way the host injects it back.
func hostCursorOf(update *scopecursor.Update, updatedAt time.Time) map[string]any {
	out := map[string]any{
		"cas_version": float64(1),
		"updated_at":  updatedAt.Format(time.RFC3339),
	}
	if update.CursorValue != "" {
		out["cursor_value"] = update.CursorValue
	}
	if update.ETag != "" {
		out["etag"] = update.ETag
	}
	if update.Serial != "" {
		out["serial"] = update.Serial
	}
	if update.WatermarkAt != "" {
		out["watermark_at"] = update.WatermarkAt
	}
	if len(update.Metadata) > 0 {
		meta := map[string]any{}
		for key, value := range update.Metadata {
			meta[key] = value
		}
		out["metadata"] = meta
	}
	return out
}

// storedCursor runs one first claim and returns its host-injected form.
func storedCursor(t *testing.T, client securityalert.RepositoryAlertClient) map[string]any {
	t.Helper()
	first := runCursorClaim(t, client, nil)
	if first.update == nil || first.update.Hold {
		t.Fatalf("first claim update = %+v, want an advance", first.update)
	}
	return hostCursorOf(first.update, cursorNow)
}

func decisionOf(t *testing.T, log, want string) {
	t.Helper()
	if !strings.Contains(log, `"cursor_decision":"`+want+`"`) {
		t.Fatalf("stderr = %q, want a %s decision line", log, want)
	}
}

func TestFirstClaimEmitsFullFactsAndAdvancesCursor(t *testing.T) {
	t.Parallel()

	out := runCursorClaim(t, scriptedClient{result: readOf(1, alertNumbered(1, "open"))}, nil)

	if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
		t.Fatalf("result = %s with %d facts, want complete with 1", out.result.State, len(out.result.Facts))
	}
	update := out.update
	if update == nil || update.Hold {
		t.Fatalf("update = %+v, want an advance", update)
	}
	if update.CursorValue != out.result.Generation.FreshnessHint || update.CursorValue == "" {
		t.Fatalf("cursor_value = %q, want the canonical freshness hint %q", update.CursorValue, out.result.Generation.FreshnessHint)
	}
	meta := update.Metadata
	if meta[scopecursor.MetaDigestVersion] != "secalert-cursor-v1" {
		t.Fatalf("digest_version = %q, want secalert-cursor-v1", meta[scopecursor.MetaDigestVersion])
	}
	if len(meta[scopecursor.MetaConfigFingerprint]) != 64 {
		t.Fatalf("config_fingerprint = %q, want a SHA-256 hex digest", meta[scopecursor.MetaConfigFingerprint])
	}
	if meta[scopecursor.MetaFullAt] != cursorNow.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want %s", meta[scopecursor.MetaFullAt], cursorNow.Format(time.RFC3339))
	}
	decisionOf(t, out.log, "miss")
}

func TestSecondClaimWithMatchingDigestIsUnchangedWithZeroFacts(t *testing.T) {
	t.Parallel()

	client := scriptedClient{result: readOf(2, alertNumbered(1, "open"), alertNumbered(2, "open"))}
	stored := storedCursor(t, client)

	out := runCursorClaim(t, client, stored)

	if out.result.State != sdk.ResultUnchanged || len(out.result.Facts) != 0 {
		t.Fatalf("result = %s with %d facts, want unchanged with 0", out.result.State, len(out.result.Facts))
	}
	if len(out.result.Statuses) != 1 || out.result.Statuses[0].Class != sdk.StatusProgress || out.result.Statuses[0].FactCount != 0 {
		t.Fatalf("statuses = %+v, want one progress status with fact_count 0", out.result.Statuses)
	}
	if out.update == nil || out.update.Hold || out.update.CursorValue != stored["cursor_value"] {
		t.Fatalf("update = %+v, want the stored cursor preserved", out.update)
	}
	if out.update.Metadata[scopecursor.MetaFullAt] != cursorNow.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want the original full_at kept", out.update.Metadata[scopecursor.MetaFullAt])
	}
	decisionOf(t, out.log, "unchanged")
}

// TestMultiPageDismissalOnLaterPageForcesFullEmit proves a dismissal that
// only shows up in the later pages of a multi-page read changes the digest and
// forces a full emission with an advanced cursor.
func TestMultiPageDismissalOnLaterPageForcesFullEmit(t *testing.T) {
	t.Parallel()

	before := scriptedClient{result: readOf(2, alertNumbered(1, "open"), alertNumbered(2, "open"))}
	stored := storedCursor(t, before)
	after := scriptedClient{result: readOf(2, alertNumbered(1, "open"), alertNumbered(2, "dismissed"))}

	out := runCursorClaim(t, after, stored)

	if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 2 {
		t.Fatalf("result = %s with %d facts, want a full complete emission", out.result.State, len(out.result.Facts))
	}
	if out.update == nil || out.update.Hold || out.update.CursorValue == stored["cursor_value"] {
		t.Fatalf("update = %+v, want an advance to the new digest", out.update)
	}
	decisionOf(t, out.log, "advanced")
}

func TestBackstopAgeCapExpiryForcesFullEmit(t *testing.T) {
	t.Parallel()

	client := scriptedClient{result: readOf(1, alertNumbered(1, "open"))}
	cases := []struct {
		name     string
		age      time.Duration
		decision string
		state    sdk.ResultState
	}{
		{"23h59m59s is still young", 24*time.Hour - time.Second, "unchanged", sdk.ResultUnchanged},
		{"exactly 24h expires", 24 * time.Hour, "backstop_forced", sdk.ResultComplete},
		{"30h expires", 30 * time.Hour, "backstop_forced", sdk.ResultComplete},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stored := storedCursor(t, client)
			meta := stored["metadata"].(map[string]any)
			meta[scopecursor.MetaFullAt] = cursorNow.Add(-tc.age).Format(time.RFC3339)

			out := runCursorClaim(t, client, stored)

			if out.result.State != tc.state {
				t.Fatalf("state = %s, want %s", out.result.State, tc.state)
			}
			decisionOf(t, out.log, tc.decision)
			if tc.state == sdk.ResultComplete {
				if len(out.result.Facts) != 1 || out.update.Metadata[scopecursor.MetaFullAt] != cursorNow.Format(time.RFC3339) {
					t.Fatalf("forced emission = %d facts, update %+v, want full facts and a refreshed full_at", len(out.result.Facts), out.update)
				}
			}
		})
	}
}

func TestMissingFullAtForcesFullEmit(t *testing.T) {
	t.Parallel()

	client := scriptedClient{result: readOf(1, alertNumbered(1, "open"))}
	stored := storedCursor(t, client)
	delete(stored["metadata"].(map[string]any), scopecursor.MetaFullAt)

	out := runCursorClaim(t, client, stored)

	if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
		t.Fatalf("result = %s with %d facts, want a forced full emission", out.result.State, len(out.result.Facts))
	}
	decisionOf(t, out.log, "backstop_forced")
}

func TestConfigFingerprintOrDigestVersionMismatchForcesFullEmit(t *testing.T) {
	t.Parallel()

	client := scriptedClient{result: readOf(1, alertNumbered(1, "open"))}
	for _, key := range []string{scopecursor.MetaConfigFingerprint, scopecursor.MetaDigestVersion} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			stored := storedCursor(t, client)
			stored["metadata"].(map[string]any)[key] = "stale"

			out := runCursorClaim(t, client, stored)

			if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
				t.Fatalf("result = %s with %d facts, want a full emission on a guard mismatch", out.result.State, len(out.result.Facts))
			}
			decisionOf(t, out.log, "miss")
			if !strings.Contains(out.log, "guard_mismatch") {
				t.Fatalf("stderr = %q, want the guard_mismatch reason", out.log)
			}
		})
	}
}

// TestChangedEffectiveConfigChangesFingerprint proves a config change (here
// the page bound) invalidates a stored cursor even with an equal digest.
func TestChangedEffectiveConfigChangesFingerprint(t *testing.T) {
	t.Parallel()

	client := scriptedClient{result: readOf(1, alertNumbered(1, "open"))}
	stored := storedCursor(t, client)
	target := hostMintedTarget()
	target["max_pages"] = float64(5)
	config := hostMintedConfig(target, "host-minted-token", hostMintedScope)
	config[scopecursor.HostConfigKey] = stored

	out := runCursorClaimConfig(t, client, config)

	if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
		t.Fatalf("result = %s with %d facts, want a full emission after a config change", out.result.State, len(out.result.Facts))
	}
	decisionOf(t, out.log, "miss")
}

func TestPartialResultAdvancesToUnconfirmedSentinelAndKeepsFacts(t *testing.T) {
	t.Parallel()

	read := readOf(2, alertNumbered(1, "open"))
	read.Truncated = true
	client := scriptedClient{result: read}
	stored := storedCursor(t, scriptedClient{result: readOf(1, alertNumbered(1, "open"))})

	out := runCursorClaim(t, client, stored)

	if out.result.State != sdk.ResultPartial || len(out.result.Facts) != 1 {
		t.Fatalf("result = %s with %d facts, want partial with its facts", out.result.State, len(out.result.Facts))
	}
	if out.result.Generation.FreshnessHint == stored["cursor_value"] {
		t.Fatalf("freshness_hint = %q, must not copy prior clean digest on partial result", out.result.Generation.FreshnessHint)
	}
	assertUnconfirmedSentinel(t, out.result, out.update)
	decisionOf(t, out.log, "advanced")
	if !strings.Contains(out.log, `"reason":"unconfirmed"`) {
		t.Fatalf("stderr = %q, want reason unconfirmed", out.log)
	}
}

// TestDegradedCompleteResultAdvancesToUnconfirmedSentinel proves a complete
// result carrying a warning (an alert skipped for an unsupported package
// ecosystem) advances the cursor to the unconfirmed sentinel instead of
// confirming or holding a stale clean cursor.
func TestDegradedCompleteResultAdvancesToUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	unsupported := alertNumbered(9, "open")
	unsupported.Dependency.Package.Ecosystem = "actions"
	unsupported.Dependency.Package.Name = "actions/checkout"
	unsupported.SecurityVulnerability.Package = unsupported.Dependency.Package
	client := scriptedClient{result: readOf(1, alertNumbered(1, "open"), unsupported)}
	stored := storedCursor(t, scriptedClient{result: readOf(1, alertNumbered(1, "open"))})

	out := runCursorClaim(t, client, stored)

	if out.result.State != sdk.ResultComplete {
		t.Fatalf("state = %s, want complete (a warning is not partial)", out.result.State)
	}
	if out.result.Generation.FreshnessHint == stored["cursor_value"] {
		t.Fatalf("freshness_hint = %q, must not copy prior clean digest on degraded result", out.result.Generation.FreshnessHint)
	}
	assertUnconfirmedSentinel(t, out.result, out.update)
	decisionOf(t, out.log, "advanced")
	if !strings.Contains(out.log, `"reason":"unconfirmed"`) {
		t.Fatalf("stderr = %q, want reason unconfirmed", out.log)
	}
}

func TestRetryableAndTerminalResultsNeverCarryACursor(t *testing.T) {
	t.Parallel()

	stored := storedCursor(t, scriptedClient{result: readOf(1, alertNumbered(1, "open"))})
	cases := []struct {
		name   string
		client securityalert.RepositoryAlertClient
		config func() map[string]any
		state  sdk.ResultState
	}{
		{
			name:   "retryable provider failure",
			client: scriptedClient{err: securityalert.GitHubDependabotError{StatusCode: 503, Message: "fetch"}},
			state:  sdk.ResultRetryable,
		},
		{
			name:   "terminal auth denied",
			client: scriptedClient{err: securityalert.GitHubDependabotError{StatusCode: 401, Message: "fetch"}},
			state:  sdk.ResultTerminal,
		},
		{
			name:   "terminal invalid config",
			client: scriptedClient{},
			config: func() map[string]any { return map[string]any{"targets": []any{}} },
			state:  sdk.ResultTerminal,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := hostMintedConfig(hostMintedTarget(), "host-minted-token", hostMintedScope)
			if tc.config != nil {
				config = tc.config()
			}
			config[scopecursor.HostConfigKey] = stored

			out := runCursorClaimConfig(t, tc.client, config)

			if out.result.State != tc.state {
				t.Fatalf("state = %s, want %s", out.result.State, tc.state)
			}
			if out.update != nil {
				t.Fatalf("update = %+v, want no cursor on a %s result", out.update, tc.state)
			}
			if strings.Contains(out.log, "scope_cursor") {
				t.Fatalf("stderr = %q, want no scope_cursor decision line on a %s result with a valid cursor", out.log, tc.state)
			}
		})
	}
}

func TestMalformedHostCursorFailsOpenToFullEmission(t *testing.T) {
	t.Parallel()

	client := scriptedClient{result: readOf(1, alertNumbered(1, "open"))}
	cases := map[string]any{
		"not_object":    "garbage",
		"unknown_field": map[string]any{"surprise": "x"},
		"oversized":     map[string]any{"cursor_value": strings.Repeat("x", 5000)},
		"bad_time":      map[string]any{"updated_at": "yesterday"},
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out := runCursorClaim(t, client, value)
			if out.result.State != sdk.ResultComplete || len(out.result.Facts) != 1 {
				t.Fatalf("result = %s with %d facts, want a full emission", out.result.State, len(out.result.Facts))
			}
			if out.update == nil || out.update.Hold || out.update.CursorValue == "" {
				t.Fatalf("update = %+v, want a fresh advance", out.update)
			}
			decisionOf(t, out.log, "ignored_invalid")
			decisionOf(t, out.log, "miss")
		})
	}
}
