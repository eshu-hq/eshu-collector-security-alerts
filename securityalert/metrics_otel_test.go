// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
)

// TestOTELMetricsRecorderExportsAllSixSeries proves every
// eshu_dp_security_alert_* instrument is exported live through
// CollectTelemetry (sdk.Result.Telemetry) with bounded labels only, that
// hostile label values collapse to "unknown", and that concurrent
// recording is race-clean.
func TestOTELMetricsRecorderExportsAllSixSeries(t *testing.T) {
	t.Setenv("TRACEPARENT", "")
	t.Setenv("TRACESTATE", "")

	var logBuf bytes.Buffer
	ctx, rt, err := sdkotel.BootstrapCollector(context.Background(), sdkotel.CollectorConfig{
		ServiceName:            "eshu-collector-security-alerts",
		LogWriter:              &logBuf,
		DisableGlobalProviders: true,
	}, sdk.Request{})
	if err != nil {
		t.Fatalf("BootstrapCollector() error = %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.Background()) })

	if _, err := NewOTELMetricsRecorder(nil, ctx); err == nil {
		t.Fatal("NewOTELMetricsRecorder(nil meter) should error")
	}
	recorder, err := NewOTELMetricsRecorder(rt.Meter("eshu-collector-security-alerts"), ctx)
	if err != nil {
		t.Fatalf("NewOTELMetricsRecorder() error = %v", err)
	}
	// A nil recorder must tolerate every observation without panicking.
	var nilRecorder *OTELMetricsRecorder
	nilRecorder.RecordFetch(ProviderGitHubDependabot, "success", time.Millisecond)
	nilRecorder.RecordRateLimited(ProviderGitHubDependabot, 1)
	nilRecorder.RecordFactsEmitted(ProviderGitHubDependabot, map[string]int64{KindRepositoryAlert: 1})
	nilRecorder.RecordTruncatedReads(ProviderGitHubDependabot, dependabotRepositoryAlertsOperation, 1)
	nilRecorder.RecordFanoutOutcome(ProviderGitHubDependabot, fanoutOutcomeComplete, 1)
	// Non-positive counts record nothing.
	recorder.RecordRateLimited(ProviderGitHubDependabot, 0)
	recorder.RecordTruncatedReads(ProviderGitHubDependabot, dependabotRepositoryAlertsOperation, -1)
	recorder.RecordFanoutOutcome(ProviderGitHubDependabot, fanoutOutcomeComplete, 0)
	recorder.RecordFactsEmitted(ProviderGitHubDependabot, map[string]int64{KindRepositoryAlert: 0})

	// Concurrent recording exercises the race detector over the shared
	// per-claim recorder.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recorder.RecordFetch(ProviderGitHubDependabot, "success", 12*time.Millisecond)
			recorder.RecordFetch("hostile provider value", "weird status class", time.Millisecond)
			recorder.RecordRateLimited(ProviderGitHubDependabot, 1)
			recorder.RecordTruncatedReads(ProviderGitHubDependabot, dependabotOrganizationAlertsOperation, 1)
			recorder.RecordTruncatedReads(ProviderGitHubDependabot, "hostile operation token", 1)
			recorder.RecordFanoutOutcome(ProviderGitHubDependabot, fanoutOutcomeComplete, 1)
			recorder.RecordFanoutOutcome(ProviderGitHubDependabot, "hostile outcome token", 1)
		}()
	}
	wg.Wait()
	recorder.RecordFactsEmitted(ProviderGitHubDependabot, map[string]int64{
		KindRepositoryAlert:     2,
		KindCodeScanningAlert:   1,
		"hostile kind string":   3,
		KindSecretScanningAlert: 1,
	})

	// Charset-valid but non-allowlisted values must collapse to unknown.
	recorder.RecordFetch("example-org", "my-repo", time.Millisecond)
	recorder.RecordFetch("ghp_lowercase_canary_1234567890abcdef", "ghp_lowercase_canary_1234567890abcdef", time.Millisecond)
	recorder.RecordFactsEmitted("example-org", map[string]int64{"my-repo": 1, "ghp_lowercase_canary_1234567890abcdef": 1})
	recorder.RecordTruncatedReads("my-repo", "example-org", 1)
	recorder.RecordFanoutOutcome("example-org", "my-repo", 1)
	recorder.RecordRateLimited("ghp_lowercase_canary_1234567890abcdef", 1)

	tel, err := rt.CollectTelemetry(ctx)
	if err != nil {
		t.Fatalf("CollectTelemetry() error = %v", err)
	}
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
		for key, value := range c.Labels {
			switch c.Name {
			case MetricsPrefix + "truncated_reads_total":
				if key == "operation" && value != dependabotOrganizationAlertsOperation && value != "unknown" {
					t.Errorf("unbounded truncated operation label %q", value)
				}
			case MetricsPrefix + "org_fanout_repositories_total":
				if key == "outcome" && value != fanoutOutcomeComplete && value != "unknown" {
					t.Errorf("unbounded fanout outcome label %q", value)
				}
			case MetricsPrefix + "provider_requests_total":
				if key == "provider" && value != ProviderGitHubDependabot && value != "unknown" {
					t.Errorf("unbounded provider label %q", value)
				}
				if key == "status_class" && value != "success" && value != "unknown" {
					t.Errorf("unbounded status_class label %q", value)
				}
			}
		}
	}
	for _, h := range tel.Histograms {
		names[h.Name] = true
		if !strings.HasPrefix(h.Name, MetricsPrefix) {
			t.Errorf("histogram %q missing manifest prefix", h.Name)
		}
	}
	for _, suffix := range []string{
		"provider_requests_total", "fetch_duration_seconds", "rate_limited_total",
		"facts_emitted_total", "truncated_reads_total", "org_fanout_repositories_total",
	} {
		if !names[MetricsPrefix+suffix] {
			t.Errorf("Result.Telemetry missing %s%s (have %v)", MetricsPrefix, suffix, names)
		}
	}

	// Fan-out and truncation counters carry the concurrent totals.
	var fanoutComplete, truncatedOrg float64
	for _, c := range tel.Counters {
		if c.Name == MetricsPrefix+"org_fanout_repositories_total" && c.Labels["outcome"] == fanoutOutcomeComplete {
			fanoutComplete += c.Value
		}
		if c.Name == MetricsPrefix+"truncated_reads_total" && c.Labels["operation"] == dependabotOrganizationAlertsOperation {
			truncatedOrg += c.Value
		}
	}
	if fanoutComplete != 16 {
		t.Errorf("org_fanout complete delta = %g, want 16", fanoutComplete)
	}
	if truncatedOrg != 16 {
		t.Errorf("truncated org delta = %g, want 16", truncatedOrg)
	}
	for _, bad := range []string{"example-org", "my-repo", "ghp_lowercase_canary_1234567890abcdef"} {
		for _, c := range tel.Counters {
			for k, v := range c.Labels {
				if v == bad {
					t.Errorf("non-allowlisted %q leaked as %s label on %s", bad, k, c.Name)
				}
			}
		}
		for _, h := range tel.Histograms {
			for k, v := range h.Labels {
				if v == bad {
					t.Errorf("non-allowlisted %q leaked as %s label on %s", bad, k, h.Name)
				}
			}
		}
	}
	wantBounds := []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}
	for _, h := range tel.Histograms {
		if h.Name == MetricsPrefix+"fetch_duration_seconds" && !reflect.DeepEqual(h.Bounds, wantBounds) {
			t.Errorf("fetch_duration_seconds Bounds = %v, want %v", h.Bounds, wantBounds)
		}
	}
}
