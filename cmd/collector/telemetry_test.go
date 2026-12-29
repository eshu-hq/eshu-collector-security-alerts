// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	collector "github.com/eshu-hq/eshu-collector-security-alerts"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

const cmdTelemetryTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func telemetryAlert() securityalert.GitHubDependabotAlert {
	return securityalert.GitHubDependabotAlert{
		Number:    42,
		State:     "open",
		HTMLURL:   "https://github.com/example-org/example-repo/security/dependabot/42",
		CreatedAt: "2026-05-20T12:00:00Z",
		UpdatedAt: "2026-05-23T10:15:00Z",
		Dependency: securityalert.GitHubDependabotDependency{
			ManifestPath: "package-lock.json",
			Scope:        "runtime",
			Package:      securityalert.GitHubDependabotPackage{Ecosystem: "npm", Name: "@scope/left-pad"},
			Relationship: "direct",
		},
		SecurityAdvisory: securityalert.GitHubDependabotSecurityAdvisory{
			GHSAID:      "GHSA-abcd-1234",
			Summary:     "Synthetic advisory",
			Description: "Synthetic advisory description",
			Severity:    "critical",
		},
		SecurityVulnerability: securityalert.GitHubDependabotSecurityVulnerability{
			VulnerableVersionRange: "<1.2.3",
			FirstPatchedVersion:    securityalert.GitHubDependabotVersion{Identifier: "1.2.3"},
			Package:                securityalert.GitHubDependabotPackage{Ecosystem: "npm", Name: "@scope/left-pad"},
		},
	}
}

// decodeStdoutWire proves stdout carries exactly one JSON document: one
// wire Result (with its cursor object) and nothing else.
func decodeStdoutWire(t *testing.T, stdout *bytes.Buffer) scopecursor.WireResult {
	t.Helper()
	var wire scopecursor.WireResult
	decoder := json.NewDecoder(stdout)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		t.Fatalf("decode stdout result: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		t.Fatal("stdout carries a second JSON value; want pure single Result")
	}
	return wire
}

func assertLiveResultTelemetry(t *testing.T, result sdk.Result) {
	t.Helper()
	if result.Telemetry == nil {
		t.Fatal("Result.Telemetry = nil, want live OTEL deltas")
	}
	if err := result.Telemetry.Validate(); err != nil {
		t.Fatalf("Result.Telemetry fails SDK validation: %v", err)
	}
	names := map[string]bool{}
	for _, c := range result.Telemetry.Counters {
		names[c.Name] = true
	}
	for _, h := range result.Telemetry.Histograms {
		names[h.Name] = true
	}
	for _, suffix := range []string{"provider_requests_total", "facts_emitted_total", "fetch_duration_seconds"} {
		if !names[collector.MetricsPrefix+suffix] {
			t.Errorf("Result.Telemetry missing %s%s (have %v)", collector.MetricsPrefix, suffix, names)
		}
	}
}

// assertCanonicalClaimLog proves every stderr line is JSON and at least one
// canonical Logger line carries the service name and the extracted trace_id.
// The remaining lines are the bounded scope_cursor diagnostic lines.
func assertCanonicalClaimLog(t *testing.T, stderr string, wantTraceID string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("stderr empty, want canonical JSON log lines")
	}
	canonical := 0
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("stderr line is not JSON %q: %v", line, err)
		}
		if entry["service_name"] == collector.ServiceName {
			canonical++
			if wantTraceID != "" && entry["trace_id"] != wantTraceID {
				t.Fatalf("stderr entry trace_id = %v, want %s (%s)", entry["trace_id"], wantTraceID, line)
			}
		}
	}
	if canonical == 0 {
		t.Fatalf("stderr carries no canonical %s line:\n%s", collector.ServiceName, stderr)
	}
}

// TestRunEmitsLiveTelemetryAndPureStdout proves the BootstrapCollector path:
// stdout is exactly one JSON Result carrying live Result.Telemetry, stderr
// carries canonical JSON claim logs joined to the request traceparent, and
// the observe/fetch spans are flushed by the bounded shutdown (verified
// with a SpanRecorder after the run returns).
func TestRunEmitsLiveTelemetryAndPureStdout(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	var req collector.Request
	if err := json.Unmarshal([]byte(claimJSON(t, "security-alert:github:example-org/example-repo")), &req); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	req.TraceContext = &sdk.TraceContext{Traceparent: cmdTelemetryTraceparent}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	recorder := tracetest.NewSpanRecorder()
	var stdout, stderr bytes.Buffer
	err = runClaimWithDeps(context.Background(), []string{"--sdk-stdio"}, bytes.NewReader(encoded),
		&stdout, &stderr, getenv(serveEnv()), time.Now,
		stubFactory([]securityalert.GitHubDependabotAlert{telemetryAlert()}),
		telemetryDeps{disableGlobalProviders: true, spanProcessor: recorder})
	if err != nil {
		t.Fatalf("runClaimWithDeps() error = %v, stderr = %s", err, stderr.String())
	}
	wire := decodeStdoutWire(t, &stdout)
	if wire.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", wire.State)
	}
	assertLiveResultTelemetry(t, wire.Result)
	assertCanonicalClaimLog(t, stderr.String(), "4bf92f3577b34da6a3ce929d0e0e4736")
	if strings.Contains(stderr.String(), "token-value") {
		t.Fatalf("stderr leaks token: %s", stderr.String())
	}

	// Spans verified post-shutdown: the run already flushed via Shutdown.
	var sawObserve, sawFetch bool
	for _, span := range recorder.Ended() {
		switch span.Name() {
		case "security_alert.observe":
			sawObserve = true
		case "security_alert.fetch":
			sawFetch = true
		}
	}
	if !sawObserve || !sawFetch {
		t.Fatalf("flushed spans = observe %t fetch %t, want both", sawObserve, sawFetch)
	}
}

// TestRunExtractsTraceContextFromEnv proves the TRACEPARENT/TRACESTATE
// environment fallback (via the injectable getenv) when the request carries
// no trace_context.
func TestRunExtractsTraceContextFromEnv(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	base := getenv(serveEnv())
	env := func(key string) string {
		switch key {
		case "TRACEPARENT":
			return cmdTelemetryTraceparent
		case "TRACESTATE":
			return "eshu=1"
		}
		return base(key)
	}

	var stdout, stderr bytes.Buffer
	err := runClaimWithDeps(context.Background(), nil,
		strings.NewReader(claimJSON(t, "security-alert:github:example-org/example-repo")),
		&stdout, &stderr, env, time.Now,
		stubFactory([]securityalert.GitHubDependabotAlert{telemetryAlert()}),
		telemetryDeps{disableGlobalProviders: true})
	if err != nil {
		t.Fatalf("runClaimWithDeps() error = %v, stderr = %s", err, stderr.String())
	}
	wire := decodeStdoutWire(t, &stdout)
	assertLiveResultTelemetry(t, wire.Result)
	assertCanonicalClaimLog(t, stderr.String(), "4bf92f3577b34da6a3ce929d0e0e4736")
}

// TestBootstrapFailureNeverLogsCredentialEndpoint proves a malformed
// credential-bearing OTLP endpoint never appears on stderr (F3).
func TestBootstrapFailureNeverLogsCredentialEndpoint(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://user:secret@:badport")
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")
	var stdout, stderr bytes.Buffer
	_ = runClaimWithDeps(context.Background(), nil,
		strings.NewReader(claimJSON(t, "security-alert:github:example-org/example-repo")),
		&stdout, &stderr, getenv(serveEnv()), time.Now,
		stubFactory([]securityalert.GitHubDependabotAlert{telemetryAlert()}),
		telemetryDeps{disableGlobalProviders: true})
	for _, bad := range []string{"secret", "user:secret", "badport", "https://user"} {
		if strings.Contains(stderr.String(), bad) {
			t.Fatalf("stderr leaks %q: %s", bad, stderr.String())
		}
	}
	// Direct: logBootstrapError emits only the bounded reason token.
	var buf bytes.Buffer
	logBootstrapError(context.Background(), &buf, "collector.telemetry_bootstrap_failed", "bootstrap collector telemetry failed", "invalid_otlp_config")
	if strings.Contains(buf.String(), "secret") || !strings.Contains(buf.String(), "invalid_otlp_config") {
		t.Fatalf("bootstrap log = %q, want bounded reason only", buf.String())
	}
}

// TestCollectAndShutdownSucceedOnCanceledContext proves WithoutCancel (F4).
func TestCollectAndShutdownSucceedOnCanceledContext(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	var logBuf bytes.Buffer
	ctx, rt, err := sdkotel.BootstrapCollector(context.Background(), sdkotel.CollectorConfig{
		ServiceName: collector.ServiceName, LogWriter: &logBuf, DisableGlobalProviders: true,
	}, sdk.Request{})
	if err != nil {
		t.Fatalf("BootstrapCollector: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := rt.CollectTelemetry(context.WithoutCancel(canceled)); err != nil {
		t.Fatalf("CollectTelemetry(WithoutCancel(canceled)) = %v", err)
	}
	if err := rt.Shutdown(context.WithoutCancel(canceled)); err != nil {
		t.Fatalf("Shutdown(WithoutCancel(canceled)) = %v", err)
	}
}

// TestDropTelemetryOverCap proves F6 result-cap dropping.
func TestDropTelemetryOverCap(t *testing.T) {
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, State: sdk.ResultComplete,
		Telemetry: &sdk.Telemetry{Counters: []sdk.CounterDelta{{Name: collector.MetricsPrefix + "provider_requests_total", Labels: map[string]string{"provider": "github_dependabot", "status_class": "success"}, Value: 1}}},
	}
	if got := maxResultBytes(map[string]any{"limits": map[string]any{"maxResultBytes": float64(10)}}); got != 10 {
		t.Fatalf("maxResultBytes = %d, want 10", got)
	}
	var stderr bytes.Buffer
	got := dropTelemetryOverCap(result, nil, 10, &stderr, nil)
	if got.Telemetry != nil {
		t.Fatal("Telemetry not dropped over cap")
	}
	if !strings.Contains(stderr.String(), "collector.telemetry_dropped_result_cap") {
		t.Fatalf("stderr = %q, want telemetry_dropped_result_cap WARN", stderr.String())
	}
	// Under cap / no cap: unchanged.
	if dropTelemetryOverCap(result, nil, 0, &stderr, nil).Telemetry == nil {
		t.Fatal("Telemetry dropped with no cap")
	}
	if dropTelemetryOverCap(result, nil, 1<<20, &stderr, nil).Telemetry == nil {
		t.Fatal("Telemetry dropped under cap")
	}
}

type failClient struct{}

func (failClient) ListRepositoryAlertsPages(context.Context, string, int) (securityalert.GitHubDependabotAlertResult, error) {
	return securityalert.GitHubDependabotAlertResult{}, securityalert.GitHubDependabotError{StatusCode: 503, Message: "fetch"}
}

func (failClient) ListOrganizationAlertsPages(context.Context, string, int) (securityalert.GitHubDependabotAlertResult, error) {
	return securityalert.GitHubDependabotAlertResult{}, securityalert.GitHubDependabotError{StatusCode: 503, Message: "fetch"}
}

// TestRunProviderFailureSpanError proves F5(b) at the command level.
func TestRunProviderFailureSpanError(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	recorder := tracetest.NewSpanRecorder()
	var stdout, stderr bytes.Buffer
	factory := func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
		return failClient{}, nil
	}
	err := runClaimWithDeps(context.Background(), nil, strings.NewReader(claimJSON(t, "security-alert:github:example-org/example-repo")), &stdout, &stderr, getenv(serveEnv()), time.Now, factory, telemetryDeps{disableGlobalProviders: true, spanProcessor: recorder})
	if err != nil {
		t.Fatalf("run: %v stderr=%s", err, stderr.String())
	}
	seen := map[string]bool{}
	for _, span := range recorder.Ended() {
		if span.Name() == "security_alert.observe" || span.Name() == "security_alert.fetch" {
			seen[span.Name()] = true
			if span.Status().Code != codes.Error {
				t.Errorf("span %s status=%v want Error", span.Name(), span.Status().Code)
			}
		}
	}
	if !seen["security_alert.observe"] || !seen["security_alert.fetch"] {
		t.Fatalf("missing spans %v", seen)
	}
}
