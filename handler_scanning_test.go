// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// handlerSecretCanary is the raw-secret stand-in the end-to-end redaction
// proof plants in every free-text and raw-value provider field.
const handlerSecretCanary = "ghp_CANARY_RAW_SECRET_DO_NOT_LEAK_999999"

// scanningProviderServer serves a GitHub API double: one npm Dependabot
// alert plus one GitHub Actions alert (skipped, not fatal), one code
// scanning alert, and one secret scanning alert whose raw-value and comment
// fields all carry the canary.
func scanningProviderServer(t *testing.T) *httptest.Server {
	t.Helper()
	dependabot, err := json.Marshal([]any{fixtureAlert(), map[string]any{
		"number": 77, "state": "open",
		"dependency": map[string]any{"package": map[string]any{"ecosystem": "actions", "name": "actions/checkout"}},
	}})
	if err != nil {
		t.Fatalf("marshal dependabot page: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/example-org/example-repo/dependabot/alerts":
			_, _ = w.Write(dependabot)
		case "/repos/example-org/example-repo/code-scanning/alerts":
			_, _ = w.Write([]byte(`[{"number":5,"state":"open","html_url":"https://github.com/example-org/example-repo/security/code-scanning/5",
				"dismissed_comment":"` + handlerSecretCanary + `",
				"rule":{"id":"go/sql-injection","severity":"error","security_severity_level":"high","tags":["external/cwe/cwe-089"],"help":"` + handlerSecretCanary + `"},
				"tool":{"name":"CodeQL","version":"2.20.0"},
				"most_recent_instance":{"ref":"refs/heads/main","commit_sha":"0123456789abcdef0123456789abcdef01234567","message":{"text":"` + handlerSecretCanary + `"},
					"location":{"path":"db.go","start_line":7,"end_line":9}}}]`))
		case "/repos/example-org/example-repo/secret-scanning/alerts":
			if r.URL.Query().Get("hide_secret") != "true" {
				http.Error(w, `{"message":"hide_secret must be pinned"}`, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`[{"number":6,"state":"open","html_url":"https://github.com/example-org/example-repo/security/secret-scanning/6",
				"secret_type":"github_personal_access_token","secret_type_display_name":"GitHub Personal Access Token",
				"secret":"` + handlerSecretCanary + `","resolution_comment":"` + handlerSecretCanary + `",
				"push_protection_bypass_request_comment":"` + handlerSecretCanary + `",
				"push_protection_bypass_request_reviewer_comment":"` + handlerSecretCanary + `",
				"validity":"active","push_protection_bypassed":true,
				"first_location_detected":{"path":".env","start_line":1,"end_line":1,"commit_sha":"fedcba9876543210fedcba9876543210fedcba98","blob_url":"https://example.invalid/?v=` + handlerSecretCanary + `"}}]`))
		default:
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// TestHandleScanningTargetEmitsAllKindsWithoutLeakingSecrets drives the
// production client end to end: config opt-in, every surface read, the
// unsupported-ecosystem alert skipped with a logged warning, the SDK
// validator admitting the result against the published contract, and zero
// canary bytes in the result or the diagnostic log.
func TestHandleScanningTargetEmitsAllKindsWithoutLeakingSecrets(t *testing.T) {
	t.Parallel()

	server := scanningProviderServer(t)
	config := testConfig(t)
	target := config["targets"].([]any)[0].(map[string]any)
	target["api_base_url"] = server.URL
	target["code_scanning_alerts"] = true
	target["secret_scanning_alerts"] = true
	target["dependabot_states"] = []any{"open", "fixed"}
	var log bytes.Buffer
	handler := Handler{
		Getenv: func(key string) string { return map[string]string{"GITHUB_TOKEN": "token-value"}[key] },
		Now:    func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
		Log:    &log,
	}
	result := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(),
		Contract:        Contract(),
		Config:          config,
	})
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q statuses = %+v, want complete", result.State, result.Statuses)
	}
	if !result.Generation.TrustedDeletion {
		t.Error("TrustedDeletion = false, want true on a complete generation")
	}
	kinds := map[string]int{}
	for _, fact := range result.Facts {
		kinds[fact.Kind]++
		if fact.Kind == FactKindRepositoryAlert && fact.Payload["collection_state_filter"] != "open,fixed" {
			t.Errorf("collection_state_filter = %v, want open,fixed", fact.Payload["collection_state_filter"])
		}
	}
	want := map[string]int{FactKindRepositoryAlert: 1, FactKindCodeScanningAlert: 1, FactKindSecretScanningAlert: 1}
	for kind, count := range want {
		if kinds[kind] != count {
			t.Fatalf("fact kinds = %v, want %v", kinds, want)
		}
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if strings.Contains(string(raw), handlerSecretCanary) {
		t.Fatalf("result leaks the raw secret canary")
	}
	if strings.Contains(log.String(), handlerSecretCanary) {
		t.Fatalf("diagnostic log leaks the raw secret canary: %s", log.String())
	}
	lines := bytes.Split(bytes.TrimSpace(log.Bytes()), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("diagnostic log = %q, want a warning line then a cursor decision line", log.String())
	}
	if !bytes.Contains(lines[1], []byte(`"cursor_decision":"advanced"`)) ||
		!bytes.Contains(lines[1], []byte(`"reason":"unconfirmed"`)) {
		t.Fatalf("cursor decision line = %q, want advanced with reason unconfirmed for a degraded complete result", lines[1])
	}
	var line map[string]any
	if err := json.Unmarshal(lines[0], &line); err != nil {
		t.Fatalf("warning log line = %q, want JSON: %v", lines[0], err)
	}
	warnings, _ := line["warnings"].(map[string]any)
	if warnings["unsupported_package_ecosystem"] != float64(1) {
		t.Errorf("logged warnings = %v, want unsupported_package_ecosystem=1", line["warnings"])
	}
}

func TestParseSettingsMapsScanningStatesAndRotation(t *testing.T) {
	t.Parallel()

	config := testConfig(t)
	target := config["targets"].([]any)[0].(map[string]any)
	target["code_scanning_alerts"] = true
	target["secret_scanning_alerts"] = true
	target["dependabot_states"] = []any{"open", " dismissed "}
	target["fanout_rotation_seconds"] = float64(900)
	parsed, err := parseSettings(config, func(string) string { return "token-value" }, testClaim().Scope.ID)
	if err != nil {
		t.Fatalf("parseSettings() error = %v", err)
	}
	got := parsed.targets[0]
	if !got.CodeScanningAlerts || !got.SecretScanningAlerts {
		t.Errorf("scanning opt-in = %v/%v, want true/true", got.CodeScanningAlerts, got.SecretScanningAlerts)
	}
	if strings.Join(got.DependabotStates, ",") != "open,dismissed" {
		t.Errorf("DependabotStates = %v, want [open dismissed]", got.DependabotStates)
	}
	if got.FanoutRotation != 15*time.Minute {
		t.Errorf("FanoutRotation = %s, want 15m", got.FanoutRotation)
	}
	if fanoutRotation(1<<40) <= 7*24*time.Hour {
		t.Error("fanoutRotation(huge) stayed inside the accepted range, want it rejected by validation")
	}
}

func TestHandleRejectsUnknownDependabotStateAsInvalidConfig(t *testing.T) {
	t.Parallel()

	config := testConfig(t)
	config["targets"].([]any)[0].(map[string]any)["dependabot_states"] = []any{"closed"}
	handler := testHandler(map[string]string{"GITHUB_TOKEN": "token-value"}, nil)
	result := handler.Handle(context.Background(), Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(),
		Contract:        Contract(),
		Config:          config,
	})
	if result.State != sdk.ResultTerminal || failureClass(result) != FailureInvalidConfig {
		t.Fatalf("State = %q class = %q, want terminal invalid_config", result.State, failureClass(result))
	}
}

func TestContractDeclaresEveryProducerKind(t *testing.T) {
	t.Parallel()

	declared := map[string]bool{}
	for _, fact := range Contract().Facts {
		declared[fact.Kind] = true
	}
	for _, kind := range securityalert.EmittedKinds() {
		if !declared[kind] {
			t.Errorf("Contract() does not declare producer kind %q", kind)
		}
	}
}
