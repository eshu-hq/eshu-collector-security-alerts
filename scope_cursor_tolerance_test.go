// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// fixedTimeClient serves the fixture alert with a fixed observed-at so two
// runs marshal to identical bytes.
type fixedTimeClient struct{ stubAlertClient }

func (fixedTimeClient) ListRepositoryAlertsPages(
	_ context.Context, _ string, _ int,
) (securityalert.GitHubDependabotAlertResult, error) {
	return securityalert.GitHubDependabotAlertResult{
		Alerts:       []securityalert.GitHubDependabotAlert{fixtureAlert()},
		PagesFetched: 1,
		ObservedAt:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}, nil
}

// cursorToleranceOutput runs one claim with the given extra top-level config
// entries and returns the marshalled result plus the stderr diagnostic text.
func cursorToleranceOutput(t *testing.T, extra map[string]any) ([]byte, string) {
	t.Helper()

	config := hostMintedConfig(hostMintedTarget(), "host-minted-token", hostMintedScope)
	for key, value := range extra {
		config[key] = value
	}
	var log bytes.Buffer
	handler := Handler{
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
		ClientFactory: func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
			return fixedTimeClient{}, nil
		},
		Log: &log,
	}
	claim := testClaim()
	claim.Deadline = time.Date(2026, 1, 2, 4, 4, 5, 0, time.UTC)
	result := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          config,
	})
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	out, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if bytes.Contains(out, []byte(`"cursor"`)) {
		t.Fatalf("result emits a cursor field; Handle returns the bare SDK result: %s", out)
	}
	return out, log.String()
}

// TestHostScopeCursorIsToleratedWithByteIdenticalOutput proves a valid
// host_scope_cursor changes nothing: no terminal error and the same bytes.
func TestHostScopeCursorIsToleratedWithByteIdenticalOutput(t *testing.T) {
	t.Parallel()

	baseline, _ := cursorToleranceOutput(t, nil)
	got, logged := cursorToleranceOutput(t, map[string]any{
		"host_scope_cursor": map[string]any{
			"cursor_value": "v1",
			"etag":         "W/\"abc\"",
			"serial":       "7",
			"watermark_at": "2026-01-01T00:00:00Z",
			"metadata":     map[string]any{"digest_version": "1"},
			"cas_version":  float64(3),
			"updated_at":   "2026-01-01T00:00:00Z",
		},
	})
	if !bytes.Equal(baseline, got) {
		t.Fatalf("output differs with valid host_scope_cursor\nbaseline: %s\ngot:      %s", baseline, got)
	}
	// A stored cursor with foreign guard metadata is a miss: one bounded
	// decision line and the same full result.
	if strings.Count(logged, "scope_cursor") != 1 || !strings.Contains(logged, `"cursor_decision":"miss"`) {
		t.Fatalf("stderr = %q, want exactly one miss decision line", logged)
	}
}

// TestHostScopeCursorMalformedFailsOpenWithByteIdenticalOutput proves a bad
// or oversized host_scope_cursor is never terminal and changes no output.
func TestHostScopeCursorMalformedFailsOpenWithByteIdenticalOutput(t *testing.T) {
	t.Parallel()

	baseline, _ := cursorToleranceOutput(t, nil)
	cases := map[string]any{
		"not_object":      "garbage",
		"unknown_field":   map[string]any{"surprise": "x"},
		"bounds_exceeded": map[string]any{"cursor_value": strings.Repeat("x", 5000)},
		"bad_timestamp":   map[string]any{"watermark_at": "yesterday"},
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, logged := cursorToleranceOutput(t, map[string]any{"host_scope_cursor": value})
			if !bytes.Equal(baseline, got) {
				t.Fatalf("output differs with malformed host_scope_cursor\nbaseline: %s\ngot:      %s", baseline, got)
			}
			if !strings.Contains(logged, `"cursor_decision":"ignored_invalid"`) {
				t.Fatalf("stderr = %q, want one ignored_invalid decision line", logged)
			}
			if strings.Count(logged, "ignored_invalid") != 1 || strings.Count(logged, `"cursor_decision":"miss"`) != 1 ||
				strings.Count(logged, "scope_cursor") != 2 {
				t.Fatalf("stderr = %q, want one ignored_invalid line then one miss line", logged)
			}
		})
	}
}

// TestParseSettingsStripsHostScopeCursor proves the strict target decode
// never sees the cursor key.
func TestParseSettingsStripsHostScopeCursor(t *testing.T) {
	t.Parallel()

	config := hostMintedConfig(hostMintedTarget(), "host-minted-token", hostMintedScope)
	config["host_scope_cursor"] = "garbage"
	parsed, err := parseSettings(config, func(string) string { return "" }, hostMintedScope)
	if err != nil {
		t.Fatalf("parseSettings error = %v, want nil", err)
	}
	if parsed.cursorInvalidReason == "" {
		t.Fatal("cursorInvalidReason empty for a malformed cursor")
	}
	if _, kept := config["host_scope_cursor"]; !kept {
		t.Fatal("caller config was mutated")
	}
}
