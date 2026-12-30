// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"github.com/eshu-hq/eshu-sdk/collector/urlredact"
)

// rawSecretCanary is a distinctive raw-secret stand-in. It must never appear
// in any byte this producer emits: facts, anchors, statuses, warnings, or
// errors.
const rawSecretCanary = "ghp_CANARY_RAW_SECRET_DO_NOT_LEAK_999999"

// canarySecretScanningPage is a GitHub secret scanning listing page whose
// every free-text and raw-value field carries the canary, including fields
// a careless producer might forward (secret, resolution_comment, the push
// protection bypass comments) and the closed-enum fields.
func canarySecretScanningPage(repository string) string {
	owner, name, _ := strings.Cut(repository, "/")
	return `[{
		"number": 11,
		"state": "resolved",
		"resolution": "` + rawSecretCanary + `",
		"resolved_at": "2026-05-24T09:00:00Z",
		"resolution_comment": "rotated ` + rawSecretCanary + `",
		"html_url": "https://github.com/` + repository + `/security/secret-scanning/11",
		"url": "https://api.github.com/repos/` + repository + `/secret-scanning/alerts/11?secret=` + rawSecretCanary + `",
		"locations_url": "https://api.github.com/repos/` + repository + `/secret-scanning/alerts/11/locations",
		"created_at": "2026-05-20T12:00:00Z",
		"updated_at": "2026-05-24T09:00:00Z",
		"secret_type": "github_personal_access_token",
		"secret_type_display_name": "GitHub Personal Access Token",
		"secret": "` + rawSecretCanary + `",
		"is_base64_encoded": false,
		"validity": "` + rawSecretCanary + `",
		"push_protection_bypassed": true,
		"push_protection_bypassed_by": {"login": "` + rawSecretCanary + `"},
		"push_protection_bypass_request_comment": "needed ` + rawSecretCanary + `",
		"push_protection_bypass_request_reviewer_comment": "ok ` + rawSecretCanary + `",
		"publicly_leaked": false,
		"multi_repo": false,
		"first_location_detected": {
			"path": "config/app.env", "start_line": 3, "end_line": 3, "start_column": 14, "end_column": 54,
			"blob_sha": "abc", "blob_url": "https://api.github.com/blob?value=` + rawSecretCanary + `",
			"commit_sha": "fedcba9876543210fedcba9876543210fedcba98",
			"commit_url": "https://api.github.com/commit?snippet=` + rawSecretCanary + `"
		},
		"has_more_locations": true,
		"repository": {"full_name": "` + repository + `", "name": "` + name + `", "owner": {"login": "` + owner + `"}},
		"nested": {"match": "` + rawSecretCanary + `", "deep": [{"raw": "` + rawSecretCanary + `"}]}
	}]`
}

// canaryCodeScanningPage carries the canary in every free-text code
// scanning field: the dismissal comment, the SARIF message, and the rule
// description and help.
func canaryCodeScanningPage(repository string) string {
	owner, name, _ := strings.Cut(repository, "/")
	return `[{
		"number": 12,
		"state": "dismissed",
		"html_url": "https://github.com/` + repository + `/security/code-scanning/12",
		"dismissed_reason": "used in tests",
		"dismissed_comment": "` + rawSecretCanary + `",
		"rule": {"id": "go/hardcoded-credentials", "severity": "error", "security_severity_level": "critical",
			"description": "` + rawSecretCanary + `", "full_description": "` + rawSecretCanary + `", "help": "` + rawSecretCanary + `",
			"tags": ["security", "external/cwe/cwe-798"]},
		"tool": {"name": "CodeQL", "version": "2.20.0"},
		"most_recent_instance": {"ref": "refs/heads/main", "commit_sha": "0123456789abcdef0123456789abcdef01234567",
			"message": {"text": "found ` + rawSecretCanary + `"},
			"location": {"path": "main.go", "start_line": 4, "end_line": 4, "start_column": 2, "end_column": 60}},
		"repository": {"full_name": "` + repository + `", "name": "` + name + `", "owner": {"login": "` + owner + `"}}
	}]`
}

func canaryServer(t *testing.T, secretStatus int, secretBody string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/dependabot/alerts"):
			_, _ = w.Write([]byte(`[]`))
		case strings.HasSuffix(r.URL.Path, "/code-scanning/alerts"):
			_, _ = w.Write([]byte(canaryCodeScanningPage("example-org/example-repo")))
		case strings.HasSuffix(r.URL.Path, "/secret-scanning/alerts"):
			if r.URL.Query().Get("hide_secret") != "true" {
				http.Error(w, `{"message":"hide_secret missing"}`, http.StatusBadRequest)
				return
			}
			w.WriteHeader(secretStatus)
			_, _ = w.Write([]byte(secretBody))
		default:
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func canarySource(t *testing.T, baseURL string) *ClaimedSource {
	t.Helper()
	source, err := NewClaimedSource(SourceConfig{
		CollectorInstanceID: "security-alert-primary",
		Targets: []TargetConfig{{
			ScopeID:              "security-alert:github:example-org/example-repo",
			Repository:           "example-org/example-repo",
			Token:                "token-value",
			AllowedRepositories:  []string{"example-org/example-repo"},
			APIBaseURL:           baseURL,
			CodeScanningAlerts:   true,
			SecretScanningAlerts: true,
		}},
		Now: func() time.Time { return time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewClaimedSource() error = %v", err)
	}
	return source
}

// TestSecretScanningRedactionCanaryNeverLeaks is the mandatory redaction
// proof: a provider response carrying the raw-secret canary in every
// free-text and raw-value field, read through the production client, yields
// a Result (every payload, correlation anchor, status, and warning) with
// zero canary bytes.
func TestSecretScanningRedactionCanaryNeverLeaks(t *testing.T) {
	t.Parallel()

	server := canaryServer(t, http.StatusOK, canarySecretScanningPage("example-org/example-repo"))
	outcome, err := canarySource(t, server.URL).CollectWithWarnings(context.Background(), collectTestClaim())
	if err != nil {
		t.Fatalf("CollectWithWarnings() error = %v", err)
	}
	result := outcome.Result
	kinds := map[string]int{}
	for _, fact := range result.Facts {
		kinds[fact.Kind]++
	}
	if kinds[KindSecretScanningAlert] != 1 || kinds[KindCodeScanningAlert] != 1 {
		t.Fatalf("fact kinds = %v, want one secret and one code scanning fact", kinds)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	warnings, err := json.Marshal(outcome.Warnings)
	if err != nil {
		t.Fatalf("marshal warnings: %v", err)
	}
	for name, blob := range map[string][]byte{"result": raw, "warnings": warnings} {
		if strings.Contains(string(blob), rawSecretCanary) {
			t.Fatalf("%s leaks the raw secret canary: %s", name, blob)
		}
	}
	for _, fact := range result.Facts {
		anchors, _ := json.Marshal(fact.Payload["correlation_anchors"])
		if strings.Contains(string(anchors), rawSecretCanary) {
			t.Fatalf("correlation_anchors leak the canary: %s", anchors)
		}
		if fact.Kind != KindSecretScanningAlert {
			continue
		}
		for _, key := range []string{"secret", "resolution_comment", "push_protection_bypass_request_comment", "validity", "resolution"} {
			if _, ok := fact.Payload[key]; ok {
				t.Errorf("secret scanning payload carries %q, want it absent", key)
			}
		}
	}
	if _, err := scanningValidator().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
}

// TestSecretScanningStampedCoverageAdmission proves a secret scanning fact
// carrying the typed collection coverage fields is admitted by
// collector.Validator, while the same stamped fact with a raw-secret key
// is still rejected without echoing the canary.
func TestSecretScanningStampedCoverageAdmission(t *testing.T) {
	t.Parallel()

	server := canaryServer(t, http.StatusOK, canarySecretScanningPage("example-org/example-repo"))
	outcome, err := canarySource(t, server.URL).CollectWithWarnings(context.Background(), collectTestClaim())
	if err != nil {
		t.Fatalf("CollectWithWarnings() error = %v", err)
	}
	result := outcome.Result
	var stamped *collector.Fact
	for i := range result.Facts {
		if result.Facts[i].Kind == KindSecretScanningAlert {
			stamped = &result.Facts[i]
		}
	}
	if stamped == nil {
		t.Fatal("no secret scanning fact collected")
	}
	for key, want := range map[string]any{
		"source_freshness":          "active",
		"collection_coverage_state": "complete",
		"collection_truncated":      false,
		"collection_pages_fetched":  int64(1),
		"collection_state_filter":   "all",
	} {
		if got := stamped.Payload[key]; got != want {
			t.Errorf("stamped %s = %v, want %v", key, got, want)
		}
	}
	if _, ok := stamped.Payload["collection_incomplete_reasons"]; ok {
		t.Errorf("complete stamped fact carries collection_incomplete_reasons, want absent")
	}
	if _, err := scanningValidator().ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult(stamped) error = %v, want admission", err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if strings.Contains(string(raw), rawSecretCanary) {
		t.Fatal("stamped result leaks the raw secret canary")
	}
	stamped.Payload["secret"] = rawSecretCanary
	_, err = scanningValidator().ValidateResult(result)
	if err == nil {
		t.Fatal("ValidateResult(stamped with raw secret) = nil, want rejection")
	}
	if strings.Contains(err.Error(), rawSecretCanary) {
		t.Fatalf("rejection echoes the canary: %v", err)
	}
}

// TestSecretScanningCanaryNeverLeaksThroughErrors proves the failure paths
// hold the same line: a provider error body or an undecodable page carrying
// the canary fails the claim without the canary in any error in the chain.
func TestSecretScanningCanaryNeverLeaksThroughErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "server error body", status: http.StatusInternalServerError, body: `{"message":"` + rawSecretCanary + `"}`},
		{name: "forbidden body", status: http.StatusForbidden, body: `{"message":"denied ` + rawSecretCanary + `"}`},
		{name: "undecodable page", status: http.StatusOK, body: `[{"number": "` + rawSecretCanary + `"`},
		{name: "malformed page", status: http.StatusOK, body: rawSecretCanary},
	} {
		server := canaryServer(t, tc.status, tc.body)
		outcome, err := canarySource(t, server.URL).CollectWithWarnings(context.Background(), collectTestClaim())
		if err == nil {
			t.Fatalf("%s: CollectWithWarnings() = nil, want a failure", tc.name)
		}
		for current := error(err); current != nil; current = errors.Unwrap(current) {
			if strings.Contains(current.Error(), rawSecretCanary) || strings.Contains(fmt.Sprintf("%+v", current), rawSecretCanary) {
				t.Fatalf("%s: error chain leaks the canary: %v", tc.name, current)
			}
		}
		raw, _ := json.Marshal(outcome)
		if strings.Contains(string(raw), rawSecretCanary) {
			t.Fatalf("%s: failure outcome leaks the canary", tc.name)
		}
	}
}

func secretScanningResult(t *testing.T, mutate func(map[string]any)) collector.Result {
	t.Helper()
	fact, err := NewSecretScanningAlertFact(goldenFixtureContext(), secretScanningFixture("example-org/example-repo", 3))
	if err != nil {
		t.Fatalf("NewSecretScanningAlertFact() error = %v", err)
	}
	if mutate != nil {
		mutate(fact.Payload)
	}
	claim := collectTestClaim()
	return collector.Result{
		ProtocolVersion: collector.ProtocolVersionV1Alpha1,
		State:           collector.ResultComplete,
		Claim:           claim,
		Generation:      collector.Generation{ID: claim.GenerationID, ObservedAt: time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)},
		Facts:           []collector.Fact{fact},
		Statuses:        []collector.Status{{Class: collector.StatusComplete, FactCount: 1}},
	}
}

// TestSecretScanningAdmissionAcceptsSecretTypeAndRejectsRawSecret is the
// mandatory admission proof against the pinned eshu-sdk collector validator:
// a metadata-only secret scanning fact (secret_type and
// secret_type_display_name included) passes, and the same fact carrying a
// raw "secret" key, or any other raw-value or free-text key, fails.
func TestSecretScanningAdmissionAcceptsSecretTypeAndRejectsRawSecret(t *testing.T) {
	t.Parallel()

	valid := secretScanningResult(t, nil)
	if valid.Facts[0].Payload["secret_type"] != "github_personal_access_token" {
		t.Fatalf("payload secret_type = %v, want the detector slug", valid.Facts[0].Payload["secret_type"])
	}
	if _, err := scanningValidator().ValidateResult(valid); err != nil {
		t.Fatalf("ValidateResult(valid secret_type fact) error = %v, want admission", err)
	}
	for _, key := range []string{"secret", "secret_value", "resolution_comment", "snippet", "push_protection_bypass_request_comment"} {
		bad := secretScanningResult(t, func(payload map[string]any) { payload[key] = rawSecretCanary })
		_, err := scanningValidator().ValidateResult(bad)
		if err == nil {
			t.Fatalf("ValidateResult(payload with %q) = nil, want rejection", key)
		}
		if strings.Contains(err.Error(), rawSecretCanary) {
			t.Fatalf("rejection for %q echoes the value: %v", key, err)
		}
	}
	codeFact, err := NewCodeScanningAlertFact(goldenFixtureContext(), codeScanningFixture("example-org/example-repo", 7))
	if err != nil {
		t.Fatalf("NewCodeScanningAlertFact() error = %v", err)
	}
	codeFact.Payload["secret_type"] = "github_personal_access_token"
	carve := valid
	carve.Facts = []collector.Fact{codeFact}
	if _, err := scanningValidator().ValidateResult(carve); err == nil {
		t.Fatal("ValidateResult(code scanning fact with secret_type) = nil, want the carve-out to stay kind-exact")
	}
}

func TestSanitizeURLAndSDKURLRedactEquivalence(t *testing.T) {
	t.Parallel()

	if got := sanitizeURL("svc:" + rawSecretCanary + "@github.internal:5432/repo"); got != "" {
		t.Fatalf("sanitizeURL(opaque credential) = %q, want empty", got)
	}
	if got := sanitizeURL("https://user:" + rawSecretCanary + "@github.internal:notaport/repo"); got != "" {
		t.Fatalf("sanitizeURL(malformed credential) = %q, want empty", got)
	}
	if _, _, err := urlredact.Authority("https://user:" + rawSecretCanary + "@github.internal:notaport/repo"); err == nil || strings.Contains(err.Error(), rawSecretCanary) {
		t.Fatalf("urlredact.Authority(malformed credential) = %v, want error without secret", err)
	}
	if _, err := transport.ParseBaseURL("github", "https://user:"+rawSecretCanary+"@api.github.com:badport"); err == nil || strings.Contains(err.Error(), rawSecretCanary) {
		t.Fatalf("ParseBaseURL(malformed credential) = %v, want error without secret", err)
	}
	if got := sanitizeURL("pkg:npm/lodash@4.17.21"); got != "pkg:npm/lodash@4.17.21" {
		t.Fatalf("sanitizeURL(purl) = %q, want pkg:npm/lodash@4.17.21", got)
	}
}

// TestSanitizeURLStripsFragmentsAndSubstringKeys proves the shared sanitizer
// redacts strictly tighter than the old local copy: fragments are cleared
// and a query key merely containing a sensitive substring is dropped, while
// benign keys survive.
func TestSanitizeURLStripsFragmentsAndSubstringKeys(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"fragment stripped", "https://github.com/example-org/example-repo/security/dependabot/42#readme", "https://github.com/example-org/example-repo/security/dependabot/42"},
		{"substring key dropped", "https://api.github.com/repos/o/r/dependabot/alerts?repo_token=abc&state=open", "https://api.github.com/repos/o/r/dependabot/alerts?state=open"},
		{"exact key dropped", "https://api.github.com/repos/o/r/dependabot/alerts?token=abc&state=open", "https://api.github.com/repos/o/r/dependabot/alerts?state=open"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := sanitizeURL(tc.value); got != tc.want {
				t.Fatalf("sanitizeURL(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}
