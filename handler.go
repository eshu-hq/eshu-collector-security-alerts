// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otelmetric "go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// Handler runs one claim. The zero value is usable: it reads the process
// environment, the wall clock, and the production GitHub client.
type Handler struct {
	// Getenv resolves credential environment variables; nil selects an
	// empty environment so missing credentials fail closed.
	Getenv func(string) string
	// Now supplies the clock; nil selects time.Now.
	Now func() time.Time
	// ClientFactory builds provider clients; nil selects the production
	// GitHub Dependabot client so tests drive the source without a network.
	ClientFactory securityalert.ClientFactory
	// Log receives the bounded JSON diagnostic lines (failure, warning, and
	// scope_cursor decision lines); nil discards them. The binary points it
	// at stderr, which the extension host's process runner does not surface
	// (it keeps only a byte count), so the lines help a local run and a
	// test, not an operator in production. The durable operator signals are
	// the Result.Telemetry deltas and the canonical Logger lines below.
	Log io.Writer
	// Meter, when set, records the eshu_dp_security_alert_* instruments on
	// live OTEL instruments (securityalert.NewOTELMetricsRecorder) so the
	// command relays them in sdk.Result.Telemetry. Nil keeps
	// DiscardMetrics. Recorder creation is non-fatal: a failure falls back
	// to DiscardMetrics.
	Meter otelmetric.Meter
	// Tracer, when set, emits the bounded security_alert.observe root span
	// and one security_alert.fetch child span per collection, carrying
	// only closed-set collector_kind, state, and failure_class tokens plus
	// counts. Nil selects a no-op tracer.
	Tracer trace.Tracer
	// Logger, when set, receives one bounded canonical claim log line per
	// HandleWithCursor call (state, failure class, counts). The command
	// passes the BootstrapCollector Logger, which writes JSON to stderr so
	// stdout stays pure JSON. Nil disables Handler-level logging.
	Logger *slog.Logger
}

func (h Handler) tracer() trace.Tracer {
	if h.Tracer != nil {
		return h.Tracer
	}
	return noop.NewTracerProvider().Tracer("eshu-collector-security-alerts")
}

// metricsRecorder returns the live OTEL recorder when a Meter is bound and
// the no-op recorder otherwise. Binding is non-fatal by design.
func (h Handler) metricsRecorder(ctx context.Context) securityalert.MetricsRecorder {
	if h.Meter == nil {
		return securityalert.DiscardMetrics()
	}
	recorder, err := securityalert.NewOTELMetricsRecorder(h.Meter, ctx)
	if err != nil {
		return securityalert.DiscardMetrics()
	}
	return recorder
}

func (h Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h Handler) getenv(key string) string {
	if h.Getenv != nil {
		return h.Getenv(key)
	}
	return ""
}

// Handle collects the security-alert target named by the claim and returns
// the SDK result the host validates and commits. It never returns facts
// together with a failure state, never lets a credential into a result, and
// echoes the claim unchanged so the host's identity check passes. A bad
// activation fails closed as terminal invalid_config before any provider
// contact. Authorization is host-enforced at emission; the satellite carries
// no grant material.
//
// Handle delegates to HandleWithCursor and discards the returned cursor
// update: when request.Config carries a matching host_scope_cursor, the
// returned result collapses to ResultUnchanged with zero facts while the
// cursor update is dropped. Cursor-aware callers must call HandleWithCursor.
func (h Handler) Handle(ctx context.Context, request Request) sdk.Result {
	result, _ := h.HandleWithCursor(ctx, request)
	return result
}

// HandleWithCursor is Handle plus the host scope cursor update to emit beside
// the result (see cursor.go). Retryable and terminal results always return a
// nil cursor update and emit no scope_cursor decision line on Log unless a
// malformed host_scope_cursor was ignored first (ignored_invalid). Any
// committed partial or degraded complete result (warning status or reason,
// empty digest, or out-of-bounds update fallback) advances the cursor to the
// explicit unconfirmed sentinel (cursor_value="security-alerts-unconfirmed",
// hold=false, empty etag/metadata) so the host clears prior validators and
// guard metadata and forces an unconditional full read on the next claim. A
// clean complete result advances the cursor to its freshness digest (plus
// single-page validators) or collapses to ResultUnchanged with the stored
// cursor preserved.
func (h Handler) HandleWithCursor(ctx context.Context, request Request) (result sdk.Result, update *scopecursor.Update) {
	started := h.now()
	ctx, span := h.tracer().Start(ctx, "security_alert.observe", trace.WithAttributes(
		attribute.String("collector_kind", CollectorKind),
	))
	defer func() {
		failureClass := resultFailureClass(result)
		span.SetAttributes(
			attribute.String("state", securityalert.BoundedLabelValue(string(result.State), "unknown")),
			attribute.String("failure_class", securityalert.BoundedLabelValue(failureClass, "none")),
			attribute.Int("fact_count", len(result.Facts)),
		)
		if failureClass != "" {
			span.SetStatus(codes.Error, securityalert.BoundedLabelValue(failureClass, "unknown"))
		} else {
			span.SetStatus(codes.Ok, "")
		}
		if h.Logger != nil {
			h.Logger.InfoContext(ctx, "security_alert claim handled",
				slog.String("state", securityalert.BoundedLabelValue(string(result.State), "unknown")),
				slog.String("failure_class", securityalert.BoundedLabelValue(failureClass, "none")),
				slog.Int("fact_count", len(result.Facts)),
				slog.Int("duration_ms", latencyMillis(h.now().Sub(started))),
			)
		}
		span.End()
	}()
	claim := request.Claim

	parsed, err := parseSettings(request.Config, h.getenv, claim.Scope.ID)
	if err != nil {
		reason := configFailureReason(err)
		h.logConfigLine(claim, reason, configFailureCount(err))
		return terminalResult(claim, started, FailureInvalidConfig, reason), nil
	}
	if parsed.cursorInvalidReason != "" {
		logScopeCursorDecision(h.Log, scopecursor.DecisionIgnoredInvalid, parsed.cursorInvalidReason)
	}
	source, err := securityalert.NewClaimedSource(securityalert.SourceConfig{
		CollectorInstanceID: claim.InstanceID,
		Targets:             parsed.targets,
		ClientFactory:       h.ClientFactory,
		Now:                 h.Now,
		Metrics:             h.metricsRecorder(ctx),
	})
	if err != nil {
		reason := configFailureReason(err)
		h.logConfigLine(claim, reason, configFailureCount(err))
		return terminalResult(claim, started, FailureInvalidConfig, reason), nil
	}
	fingerprint := cursorConfigFingerprint(claim, parsed.targets)
	prior := priorETags(parsed, fingerprint, started)
	fetchCtx, fetchSpan := h.tracer().Start(ctx, "security_alert.fetch", trace.WithAttributes(
		attribute.String("collector_kind", CollectorKind),
	))
	outcome, err := source.CollectConditional(fetchCtx, claim, prior)
	fetchSpan.SetAttributes(attribute.Int("fact_count", len(outcome.Result.Facts)))
	if err != nil {
		fetchSpan.SetStatus(codes.Error, "collect_failed")
	} else {
		fetchSpan.SetStatus(codes.Ok, "")
	}
	fetchSpan.End()
	if err == nil {
		if outcome.NotModified && len(prior) > 0 && !isUnconfirmedCursor(parsed.cursor.CursorValue) {
			// Every enabled family answered 304 to a validator that was only
			// sent under a matching guard and an unexpired backstop.
			logScopeCursorDecision(h.Log, scopecursor.DecisionUnchanged, "etag")
			return unchangedResult(claim, started, parsed.cursor.CursorValue), preservedCursor(parsed.cursor)
		}
		h.logWarnings(claim, outcome.Warnings)
		return h.decideCursor(outcome, parsed, fingerprint, started)
	}
	var providerFailure transport.ProviderFailure
	if errors.As(err, &providerFailure) {
		h.logLine(claim, providerFailure.FailureClass(), providerFailure.FailureOperation(), "")
		return providerResult(claim, started, providerFailure), nil
	}
	if isDeadlineExceeded(err) {
		h.logLine(claim, FailureClaimDeadline, "", "")
		return failureResult(claim, started, FailureClaimDeadline, false, 0), nil
	}
	h.logLine(claim, FailureInvalidEvidence, "", "")
	return terminalResult(claim, started, FailureInvalidEvidence, ""), nil
}

// logLine writes one bounded diagnostic line: the claim identity the host
// already knows plus the failure vocabulary and, for config failures, the
// bounded reason code that distinguishes the fail-closed cause. It never
// carries a credential, a URL, or a provider body.
func (h Handler) logLine(claim sdk.Claim, class, operation, reason string) {
	h.writeLine(claim, class, operation, reason, 0)
}

// logConfigLine is logLine for an invalid_config failure: it adds the count of
// offending entries a counted reason such as target_scope_mismatch carries.
func (h Handler) logConfigLine(claim sdk.Claim, reason string, count int) {
	h.writeLine(claim, FailureInvalidConfig, "", reason, count)
}

// logWarnings writes one bounded diagnostic line for a successful claim
// that skipped alerts or found a scanning surface unavailable: the claim
// identity plus the closed warning reason codes and their counts. It never
// carries a repository, package, URL, credential, or provider value.
func (h Handler) logWarnings(claim sdk.Claim, warnings map[string]int) {
	if h.Log == nil || len(warnings) == 0 {
		return
	}
	entry := map[string]any{
		"component_id": claim.ComponentID,
		"instance_id":  claim.InstanceID,
		"scope_id":     claim.Scope.ID,
		"work_item_id": claim.WorkItemID,
		"warnings":     warnings,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = h.Log.Write(append(line, '\n'))
}

// resultFailureClass returns the first failure-class status token on the
// result, or "" when the claim carries none.
func resultFailureClass(result sdk.Result) string {
	for _, status := range result.Statuses {
		if status.FailureClass != "" {
			return status.FailureClass
		}
	}
	return ""
}

func (h Handler) writeLine(claim sdk.Claim, class, operation, reason string, count int) {
	if h.Log == nil {
		return
	}
	entry := map[string]any{
		"component_id":  claim.ComponentID,
		"instance_id":   claim.InstanceID,
		"scope_id":      claim.Scope.ID,
		"work_item_id":  claim.WorkItemID,
		"failure_class": class,
		"operation":     operation,
	}
	if reason != "" {
		entry["reason"] = reason
	}
	if reason == reasonTargetScopeMismatch {
		entry["mismatched_targets"] = count
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = h.Log.Write(append(line, '\n'))
}
