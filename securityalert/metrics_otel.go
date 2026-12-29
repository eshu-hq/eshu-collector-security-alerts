// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package securityalert

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otelmetric "go.opentelemetry.io/otel/metric"
)

// MetricsPrefix is the manifest-declared prefix of every OTEL instrument
// this package records. It must stay in sync with telemetry.metricsPrefix
// in manifest.yaml and collector.MetricsPrefix.
const MetricsPrefix = "eshu_dp_security_alert_"

// OTELMetricsRecorder adapts MetricsRecorder onto OpenTelemetry instruments
// under MetricsPrefix so the command's BootstrapCollector runtime relays
// live deltas in sdk.Result.Telemetry. ConvertResourceMetrics exports
// counters and histograms only, so fetch latency is a histogram and every
// other signal is a counter. Label values pass through BoundedLabelValue,
// so a hostile provider, status, kind, operation, or outcome string can
// never inject an unbounded or leaky series label; no URL, token,
// repository, or provider body is ever recorded. The recorder is built per
// claim with the claim context, so it needs no internal locking beyond the
// OTEL SDK's own.
type OTELMetricsRecorder struct {
	ctx              context.Context
	providerRequests otelmetric.Int64Counter
	fetchSeconds     otelmetric.Float64Histogram
	rateLimited      otelmetric.Int64Counter
	factsEmitted     otelmetric.Int64Counter
	truncatedReads   otelmetric.Int64Counter
	orgFanout        otelmetric.Int64Counter
}

// NewOTELMetricsRecorder creates the eshu_dp_security_alert_* instruments
// on meter and returns a recorder attributing observations to ctx. A nil
// meter is an error; a nil ctx records against the background context.
func NewOTELMetricsRecorder(meter otelmetric.Meter, ctx context.Context) (*OTELMetricsRecorder, error) {
	if meter == nil {
		return nil, fmt.Errorf("securityalert: OTEL metrics recorder requires a non-nil Meter")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r := &OTELMetricsRecorder{ctx: ctx}
	var err error
	if r.providerRequests, err = meter.Int64Counter(MetricsPrefix+"provider_requests_total",
		otelmetric.WithDescription("Total provider security-alert requests by provider and status class"), otelmetric.WithUnit("{request}")); err != nil {
		return nil, fmt.Errorf("securityalert: create provider_requests_total instrument: %w", err)
	}
	if r.fetchSeconds, err = meter.Float64Histogram(MetricsPrefix+"fetch_duration_seconds",
		otelmetric.WithDescription("Provider security-alert fetch latency in seconds by provider and status class"), otelmetric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("securityalert: create fetch_duration_seconds instrument: %w", err)
	}
	if r.rateLimited, err = meter.Int64Counter(MetricsPrefix+"rate_limited_total",
		otelmetric.WithDescription("Total provider security-alert requests that ended rate limited by provider"), otelmetric.WithUnit("{request}")); err != nil {
		return nil, fmt.Errorf("securityalert: create rate_limited_total instrument: %w", err)
	}
	if r.factsEmitted, err = meter.Int64Counter(MetricsPrefix+"facts_emitted_total",
		otelmetric.WithDescription("Total provider security-alert source facts emitted by provider and fact kind"), otelmetric.WithUnit("{fact}")); err != nil {
		return nil, fmt.Errorf("securityalert: create facts_emitted_total instrument: %w", err)
	}
	if r.truncatedReads, err = meter.Int64Counter(MetricsPrefix+"truncated_reads_total",
		otelmetric.WithDescription("Provider security-alert reads that hit max_pages before the provider stream ended, by provider and endpoint operation"), otelmetric.WithUnit("{read}")); err != nil {
		return nil, fmt.Errorf("securityalert: create truncated_reads_total instrument: %w", err)
	}
	if r.orgFanout, err = meter.Int64Counter(MetricsPrefix+"org_fanout_repositories_total",
		otelmetric.WithDescription("Allowlisted repositories handled by the per-repository fan-out after a truncated org-scope security-alert read, by provider and outcome"), otelmetric.WithUnit("{repository}")); err != nil {
		return nil, fmt.Errorf("securityalert: create org_fanout_repositories_total instrument: %w", err)
	}
	return r, nil
}

// RecordFetch records one fetch counter delta and its latency histogram.
func (r *OTELMetricsRecorder) RecordFetch(provider string, statusClass string, latency time.Duration) {
	if r == nil {
		return
	}
	attrs := otelmetric.WithAttributes(
		attribute.String("provider", BoundedLabelValue(provider, "unknown")),
		attribute.String("status_class", BoundedLabelValue(statusClass, "unknown")),
	)
	r.providerRequests.Add(r.ctx, 1, attrs)
	if latency >= 0 {
		r.fetchSeconds.Record(r.ctx, latency.Seconds(), attrs)
	}
}

// RecordRateLimited records provider-throttled requests.
func (r *OTELMetricsRecorder) RecordRateLimited(provider string, count int) {
	if r == nil || count <= 0 {
		return
	}
	r.rateLimited.Add(r.ctx, int64(count), otelmetric.WithAttributes(
		attribute.String("provider", BoundedLabelValue(provider, "unknown")),
	))
}

// RecordFactsEmitted records emitted facts by kind.
func (r *OTELMetricsRecorder) RecordFactsEmitted(provider string, counts map[string]int64) {
	if r == nil {
		return
	}
	for kind, count := range counts {
		if count <= 0 {
			continue
		}
		r.factsEmitted.Add(r.ctx, count, otelmetric.WithAttributes(
			attribute.String("provider", BoundedLabelValue(provider, "unknown")),
			attribute.String("kind", BoundedLabelValue(kind, "unknown")),
		))
	}
}

// RecordTruncatedReads records provider reads that hit max_pages before
// the provider stream ended.
func (r *OTELMetricsRecorder) RecordTruncatedReads(provider string, operation string, count int) {
	if r == nil || count <= 0 {
		return
	}
	r.truncatedReads.Add(r.ctx, int64(count), otelmetric.WithAttributes(
		attribute.String("provider", BoundedLabelValue(provider, "unknown")),
		attribute.String("operation", BoundedLabelValue(operation, "unknown")),
	))
}

// RecordFanoutOutcome records allowlisted repositories handled by an org
// fan-out, labeled by closed outcome.
func (r *OTELMetricsRecorder) RecordFanoutOutcome(provider string, outcome string, count int) {
	if r == nil || count <= 0 {
		return
	}
	r.orgFanout.Add(r.ctx, int64(count), otelmetric.WithAttributes(
		attribute.String("provider", BoundedLabelValue(provider, "unknown")),
		attribute.String("outcome", BoundedLabelValue(outcome, "unknown")),
	))
}

// BoundedLabelValue maps a candidate label value onto the bounded token
// charset the SDK Telemetry validator accepts ([a-z0-9_.-], at most 64
// bytes). Anything else records as fallback, so an unexpected value can
// never inject a high-cardinality or leaky series label.
func BoundedLabelValue(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return fallback
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			continue
		}
		return fallback
	}
	return value
}
