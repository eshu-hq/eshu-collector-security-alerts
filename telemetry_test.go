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
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

const telemetryTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

// TestBootstrapExtractsTraceContextFromRequest proves the W3C traceparent on
// Request.TraceContext becomes the active span context.
func TestBootstrapExtractsTraceContextFromRequest(t *testing.T) {
	// Not parallel: BootstrapCollector reads TRACEPARENT/TRACESTATE from the
	// process environment as a fallback.
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	var logBuf bytes.Buffer
	request := Request{TraceContext: &sdk.TraceContext{Traceparent: telemetryTraceparent, Tracestate: "eshu=1"}}
	ctx, rt, err := sdkotel.BootstrapCollector(context.Background(), sdkotel.CollectorConfig{
		ServiceName:            ServiceName,
		LogWriter:              &logBuf,
		DisableGlobalProviders: true,
	}, request.SDKRequest())
	if err != nil {
		t.Fatalf("BootstrapCollector() error = %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })

	sc := trace.SpanContextFromContext(ctx)
	if got := sc.TraceID().String(); got != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("extracted trace ID = %q, want request traceparent trace ID", got)
	}
	if !sc.IsRemote() {
		t.Fatal("extracted span context should be remote")
	}
}

// TestBootstrapExtractsTraceContextFromEnv proves the TRACEPARENT/TRACESTATE
// environment fallback when the request carries no trace_context.
func TestBootstrapExtractsTraceContextFromEnv(t *testing.T) {
	t.Setenv("TRACEPARENT", telemetryTraceparent)
	t.Setenv("TRACESTATE", "eshu=1")

	var logBuf bytes.Buffer
	ctx, rt, err := sdkotel.BootstrapCollector(context.Background(), sdkotel.CollectorConfig{
		ServiceName:            ServiceName,
		LogWriter:              &logBuf,
		DisableGlobalProviders: true,
	}, Request{}.SDKRequest())
	if err != nil {
		t.Fatalf("BootstrapCollector() error = %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })

	if got := trace.SpanContextFromContext(ctx).TraceID().String(); got != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("env-extracted trace ID = %q, want TRACEPARENT trace ID", got)
	}
}

// telemetryRuntime bootstraps a per-test collector runtime writing canonical
// logs to logBuf.
func telemetryRuntime(t *testing.T, logBuf *bytes.Buffer) (context.Context, *sdkotel.CollectorRuntime) {
	t.Helper()
	request := Request{TraceContext: &sdk.TraceContext{Traceparent: telemetryTraceparent}}
	ctx, rt, err := sdkotel.BootstrapCollector(context.Background(), sdkotel.CollectorConfig{
		ServiceName:            ServiceName,
		ServiceVersion:         ServiceVersion,
		LogWriter:              logBuf,
		DisableGlobalProviders: true,
	}, request.SDKRequest())
	if err != nil {
		t.Fatalf("BootstrapCollector() error = %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })
	return ctx, rt
}

func assertTelemetrySeries(t *testing.T, tel *sdk.Telemetry, suffixes ...string) {
	t.Helper()
	if tel == nil {
		t.Fatal("CollectTelemetry() = nil, want live deltas")
	}
	if err := tel.Validate(); err != nil {
		t.Fatalf("telemetry fails SDK validation: %v", err)
	}
	names := map[string]bool{}
	for _, c := range tel.Counters {
		names[c.Name] = true
		if !strings.HasPrefix(c.Name, MetricsPrefix) {
			t.Errorf("counter %q missing manifest prefix", c.Name)
		}
	}
	for _, h := range tel.Histograms {
		names[h.Name] = true
		if !strings.HasPrefix(h.Name, MetricsPrefix) {
			t.Errorf("histogram %q missing manifest prefix", h.Name)
		}
	}
	for _, suffix := range suffixes {
		if !names[MetricsPrefix+suffix] {
			t.Errorf("Result.Telemetry missing %s%s (have %v)", MetricsPrefix, suffix, names)
		}
	}
	raw, err := json.Marshal(tel)
	if err != nil {
		t.Fatalf("marshal telemetry: %v", err)
	}
	for _, secret := range []string{"token-value", "host-minted-token", "example-org/example-repo", "github.com"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("telemetry leaks %q: %s", secret, raw)
		}
	}
}

// TestHandlerLiveTelemetrySpansAndCanonicalLogs proves one truncated
// repository claim records live provider, facts, and truncation deltas,
// emits security_alert.observe and security_alert.fetch spans with bounded
// attributes only, and writes canonical JSON claim logs carrying the
// extracted trace_id. Spans are verified with a SpanRecorder after the
// tracer provider shuts down.
func TestHandlerLiveTelemetrySpansAndCanonicalLogs(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	var logBuf, diagBuf bytes.Buffer
	ctx, rt := telemetryRuntime(t, &logBuf)
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))

	handler := Handler{
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return cursorNow },
		ClientFactory: func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
			return scriptedClient{result: securityalert.GitHubDependabotAlertResult{
				Alerts:       []securityalert.GitHubDependabotAlert{fixtureAlert()},
				PagesFetched: 2,
				Truncated:    true,
				ObservedAt:   cursorNow,
			}}, nil
		},
		Log:    &diagBuf,
		Meter:  rt.Meter(ServiceName),
		Tracer: provider.Tracer(ServiceName),
		Logger: rt.Logger,
	}
	claim := testClaim()
	claim.Deadline = cursorNow.Add(time.Hour)
	result, _ := handler.HandleWithCursor(ctx, Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          hostMintedConfig(hostMintedTarget(), "host-minted-token", hostMintedScope),
		TraceContext:    &sdk.TraceContext{Traceparent: telemetryTraceparent},
	})
	if len(result.Facts) != 1 {
		t.Fatalf("facts = %d, want 1 (state %s)", len(result.Facts), result.State)
	}

	tel, err := rt.CollectTelemetry(ctx)
	if err != nil {
		t.Fatalf("CollectTelemetry() error = %v", err)
	}
	assertTelemetrySeries(t, tel,
		"provider_requests_total", "fetch_duration_seconds", "facts_emitted_total", "truncated_reads_total")

	// Verify spans post-shutdown: Ended returns only flushed spans.
	if err := provider.Shutdown(context.Background()); err != nil {
		t.Fatalf("provider.Shutdown() error = %v", err)
	}
	var sawObserve, sawFetch bool
	for _, span := range recorder.Ended() {
		switch span.Name() {
		case "security_alert.observe":
			sawObserve = true
		case "security_alert.fetch":
			sawFetch = true
		default:
			t.Errorf("unexpected span name %q", span.Name())
		}
		for _, kv := range span.Attributes() {
			switch string(kv.Key) {
			case "collector_kind", "state", "failure_class", "fact_count":
			default:
				t.Errorf("span %q carries unapproved attribute %q", span.Name(), kv.Key)
			}
		}
		attrs, err := json.Marshal(span.Attributes())
		if err != nil {
			t.Fatalf("marshal span attributes: %v", err)
		}
		if strings.Contains(string(attrs), "host-minted-token") || strings.Contains(string(attrs), "example-org") {
			t.Errorf("span %q leaks token or repository: %s", span.Name(), attrs)
		}
	}
	if !sawObserve || !sawFetch {
		t.Fatalf("spans = observe %t fetch %t, want both", sawObserve, sawFetch)
	}

	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("canonical log buffer empty, want JSON claim lines")
	}
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not canonical JSON %q: %v", line, err)
		}
		if entry["service_name"] != ServiceName {
			t.Fatalf("log entry service_name = %v, want %s (%s)", entry["service_name"], ServiceName, line)
		}
		if entry["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatalf("log entry trace_id = %v, want request traceparent trace ID (%s)", entry["trace_id"], line)
		}
	}
	if strings.Contains(logBuf.String(), "host-minted-token") {
		t.Fatalf("canonical logs leak the credential: %s", logBuf.String())
	}
}

// TestHandlerFanoutOutcomeIsLiveTelemetry proves an organization fan-out
// claim records the org_fanout_repositories_total counter live.
func TestHandlerFanoutOutcomeIsLiveTelemetry(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	var logBuf, diagBuf bytes.Buffer
	ctx, rt := telemetryRuntime(t, &logBuf)

	target := hostMintedTarget()
	target["scope"] = "org"
	target["scope_id"] = hostMintedScope
	target["organization"] = "example-org"
	target["repository"] = ""
	target["allowed_repositories"] = []any{"example-org/repo-a", "example-org/repo-b"}

	handler := Handler{
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return cursorNow },
		ClientFactory: func(securityalert.TargetConfig) (securityalert.RepositoryAlertClient, error) {
			return fanoutClient{}, nil
		},
		Log:    &diagBuf,
		Meter:  rt.Meter(ServiceName),
		Logger: rt.Logger,
	}
	claim := testClaim()
	claim.Deadline = cursorNow.Add(time.Hour)
	result, _ := handler.HandleWithCursor(ctx, Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           claim,
		Contract:        Contract(),
		Config:          hostMintedConfig(target, "host-minted-token", hostMintedScope),
		TraceContext:    &sdk.TraceContext{Traceparent: telemetryTraceparent},
	})
	if result.State != sdk.ResultPartial {
		t.Fatalf("state = %s, want partial for a fan-out with a disabled repository", result.State)
	}

	tel, err := rt.CollectTelemetry(ctx)
	if err != nil {
		t.Fatalf("CollectTelemetry() error = %v", err)
	}
	assertTelemetrySeries(t, tel,
		"provider_requests_total", "facts_emitted_total", "truncated_reads_total", "org_fanout_repositories_total")
	var fanoutTotal float64
	for _, c := range tel.Counters {
		if c.Name == MetricsPrefix+"org_fanout_repositories_total" {
			fanoutTotal += c.Value
		}
	}
	if fanoutTotal < 1 {
		t.Fatalf("org fan-out delta = %g, want >= 1", fanoutTotal)
	}
}
