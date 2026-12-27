// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/internal/scopecursor"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

func TestConfigFingerprintExcludesCredentialsAndCoversShape(t *testing.T) {
	t.Parallel()

	claim := testClaim()
	base := securityalert.TargetConfig{
		Provider: "github_dependabot", Scope: "repository", ScopeID: claim.Scope.ID,
		Repository: "example-org/example-repo", Token: "secret-one", TokenProvider: nil,
		AuthMode: securityalert.AuthModeTokenEnv, AllowedRepositories: []string{"b/x", "a/y"},
		DependabotStates: []string{"open", "fixed"}, MaxPages: 2,
	}
	fp := cursorConfigFingerprint(claim, []securityalert.TargetConfig{base})
	if len(fp) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex chars", fp)
	}

	rotated := base
	rotated.Token = "secret-two"
	if cursorConfigFingerprint(claim, []securityalert.TargetConfig{rotated}) != fp {
		t.Fatal("fingerprint changed with the token; credentials must never be fingerprinted")
	}
	reordered := base
	reordered.AllowedRepositories = []string{"a/y", "b/x"}
	reordered.DependabotStates = []string{"fixed", "open"}
	if cursorConfigFingerprint(claim, []securityalert.TargetConfig{reordered}) != fp {
		t.Fatal("fingerprint changed with list order; equal sets must hash equal")
	}
	for name, mutate := range map[string]func(*securityalert.TargetConfig){
		"allowlist":    func(c *securityalert.TargetConfig) { c.AllowedRepositories = []string{"a/y"} },
		"states":       func(c *securityalert.TargetConfig) { c.DependabotStates = []string{"open"} },
		"code":         func(c *securityalert.TargetConfig) { c.CodeScanningAlerts = true },
		"secret":       func(c *securityalert.TargetConfig) { c.SecretScanningAlerts = true },
		"max pages":    func(c *securityalert.TargetConfig) { c.MaxPages = 3 },
		"api base url": func(c *securityalert.TargetConfig) { c.APIBaseURL = "https://ghe.example.test" },
		"org enum":     func(c *securityalert.TargetConfig) { c.EnumerateOrgRepositories = true },
	} {
		changed := base
		mutate(&changed)
		if cursorConfigFingerprint(claim, []securityalert.TargetConfig{changed}) == fp {
			t.Fatalf("fingerprint ignored a %s change", name)
		}
	}
	otherInstance := claim
	otherInstance.InstanceID = "other"
	if cursorConfigFingerprint(otherInstance, []securityalert.TargetConfig{base}) == fp {
		t.Fatal("fingerprint ignored the collector instance id")
	}
}

func TestEmittedCursorNeverCarriesCredentialsOrURLs(t *testing.T) {
	t.Parallel()

	out := runCursorClaim(t, scriptedClient{result: readOf(1, alertNumbered(1, "open"))}, nil)
	raw, err := scopecursor.MarshalResult(out.result, out.update)
	if err != nil {
		t.Fatalf("MarshalResult() error = %v", err)
	}
	var wire struct {
		Cursor json.RawMessage `json:"cursor"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil || len(wire.Cursor) == 0 {
		t.Fatalf("result carries no cursor object: %v", err)
	}
	for _, forbidden := range []string{"host-minted-token", "http://", "https://", "github.com"} {
		if strings.Contains(string(wire.Cursor), forbidden) {
			t.Fatalf("cursor %s carries %q", wire.Cursor, forbidden)
		}
	}
}

func TestEncodeETagsRespectsWireBound(t *testing.T) {
	t.Parallel()

	if got := encodeETags(nil); got != "" {
		t.Fatalf("encodeETags(nil) = %q, want empty", got)
	}
	small := map[string]string{"list_repo_alerts": `W/"abc"`}
	packed := encodeETags(small)
	if packed == "" || len(packed) > scopecursor.MaxETagBytes {
		t.Fatalf("encodeETags(small) = %q, want a bounded packed form", packed)
	}
	if decoded := decodeETags(packed); decoded["list_repo_alerts"] != `W/"abc"` {
		t.Fatalf("decodeETags round trip = %v", decoded)
	}
	huge := map[string]string{"list_repo_alerts": strings.Repeat("x", scopecursor.MaxETagBytes)}
	if got := encodeETags(huge); got != "" {
		t.Fatalf("encodeETags(huge) = %d bytes, want empty past the %d byte bound", len(got), scopecursor.MaxETagBytes)
	}
	for _, bad := range []string{"", "not json", "[]", "{}", `{"a":1}`} {
		if got := decodeETags(bad); got != nil {
			t.Fatalf("decodeETags(%q) = %v, want nil", bad, got)
		}
	}
}

func TestInvalidUpdateFallsBackToUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	var log bytes.Buffer
	handler := Handler{Log: &log}
	result := sdk.Result{State: sdk.ResultComplete}
	_, update := handler.validated(
		result,
		&scopecursor.Update{CursorValue: strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)},
		scopecursor.DecisionAdvanced, "",
	)
	assertUnconfirmedSentinel(t, result, update)
	if strings.Contains(log.String(), `"held"`) ||
		!strings.Contains(log.String(), `"cursor_decision":"advanced"`) ||
		!strings.Contains(log.String(), `"reason":"invalid_update"`) {
		t.Fatalf("stderr = %q, want advanced with reason invalid_update for a rejected update", log.String())
	}
}
