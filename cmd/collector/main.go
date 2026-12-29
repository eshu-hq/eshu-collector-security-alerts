// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/seed"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	collector "github.com/eshu-hq/eshu-collector-security-alerts"
	"github.com/eshu-hq/eshu-collector-security-alerts/securityalert"
)

// telemetryDeps carries test-only telemetry hooks for runClaimWithDeps. The
// zero value is the production path.
type telemetryDeps struct {
	disableGlobalProviders bool
	spanProcessor          sdktrace.SpanProcessor
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv, time.Now, nil); err != nil {
		fmt.Fprintf(os.Stderr, "collector: %v\n", err)
		os.Exit(1)
	}
}

// run dispatches on the first argument: "seed" installs the binary and
// manifest, anything else serves one claim.
func run(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	now func() time.Time,
	factory securityalert.ClientFactory,
) error {
	if len(args) > 0 && args[0] == "seed" {
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("seed: resolve own executable: %w", err)
		}
		return seed.Run(args[1:], stdout, getenv, executable, collector.ManifestYAML)
	}
	return runClaim(ctx, args, stdin, stdout, stderr, getenv, now, factory)
}

func runClaim(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	now func() time.Time,
	factory securityalert.ClientFactory,
) error {
	return runClaimWithDeps(ctx, args, stdin, stdout, stderr, getenv, now, factory, telemetryDeps{})
}

func runClaimWithDeps(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	getenv func(string) string,
	now func() time.Time,
	factory securityalert.ClientFactory,
	tdeps telemetryDeps,
) error {
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(stderr)
	// --sdk-stdio is the documented process-adapter argument. Serving one
	// claim from stdin is the only claim mode, so the flag only has to parse.
	flags.Bool("sdk-stdio", true, "read one collector SDK host request from stdin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	request, err := collector.ParseRequest(stdin)
	if err != nil {
		return err
	}

	// BootstrapCollector extracts W3C trace context from the request (or the
	// TRACEPARENT/TRACESTATE environment fallback), records metrics for
	// Result.Telemetry, exports bounded OTLP spans, and logs canonical JSON
	// to stderr only, so stdout stays pure JSON collector.Result.
	rtCtx, rt := bootstrapTelemetry(ctx, stderr, request, getenv, tdeps)

	// The claim deadline is the initial lease expiry. The collector stops
	// early with a retryable result of its own instead of being killed
	// mid-request: it stops starting provider calls at the deadline minus
	// min(2s, 5% of the time left).
	runCtx, cancel, ok := claimContext(rtCtx, now(), request.Claim.Deadline)
	defer cancel()

	var result sdk.Result
	var update *scopecursor.Update
	if !ok {
		result = collector.DeadlineExceededResult(request.Claim, now())
	} else {
		handler := collector.Handler{Getenv: getenv, Now: now, ClientFactory: factory, Log: stderr}
		if rt != nil {
			handler.Meter = rt.Meter(collector.ServiceName)
			handler.Tracer = rt.Tracer(collector.ServiceName)
			handler.Logger = rt.Logger
		}
		result, update = handler.HandleWithCursor(runCtx, request)
	}
	if rt != nil {
		collectCtx := context.WithoutCancel(rtCtx)
		if tel, telErr := rt.CollectTelemetry(collectCtx); telErr != nil {
			rt.Logger.WarnContext(collectCtx, "collect telemetry delta failed",
				telemetrycontract.EventAttr("collector.telemetry_collect_failed"),
				slog.String("reason", "collect_failed"),
			)
		} else if tel != nil {
			result.Telemetry = tel
		}
		logSummary(rtCtx, rt.Logger, result)
		// Flush bounded OTLP spans before writing the result; shutdown is
		// non-fatal and capped by the SDK default timeout.
		_ = rt.Shutdown(context.WithoutCancel(rtCtx))
	}
	result = dropTelemetryOverCap(result, update, maxResultBytes(request.Config), stderr, rt)
	if err := scopecursor.Encode(stdout, result, update); err != nil {
		return fmt.Errorf("write result: %w", err)
	}
	return nil
}

// claimContext bounds one claim by its deadline minus a safety margin. It
// reports false when no deadline is left; the caller then fails the claim
// retryable without provider contact.
func claimContext(ctx context.Context, now time.Time, deadline time.Time) (context.Context, context.CancelFunc, bool) {
	if deadline.IsZero() {
		return ctx, func() {}, true
	}
	remaining := deadline.Sub(now)
	if remaining <= 0 {
		return ctx, func() {}, false
	}
	margin := remaining / 20
	if margin > 2*time.Second {
		margin = 2 * time.Second
	}
	if margin >= remaining {
		return ctx, func() {}, false
	}
	bounded, cancel := context.WithTimeout(ctx, remaining-margin)
	return bounded, cancel, true
}

// bootstrapTelemetry runs BootstrapCollector for one claim. Telemetry is
// strictly non-fatal: a bootstrap failure degrades to no Result.Telemetry
// rather than failing the claim. TRACEPARENT/TRACESTATE are read through
// the injectable getenv when the request carries no trace_context, so hosts
// on legacy protocols still propagate via the process environment (the SDK
// itself also falls back to the process env when TraceContext is nil).
func bootstrapTelemetry(
	ctx context.Context,
	stderr io.Writer,
	request collector.Request,
	getenv func(string) string,
	tdeps telemetryDeps,
) (context.Context, *sdkotel.CollectorRuntime) {
	sdkReq := request.SDKRequest()
	if (sdkReq.TraceContext == nil || strings.TrimSpace(sdkReq.TraceContext.Traceparent) == "") && getenv != nil {
		if tp := strings.TrimSpace(getenv("TRACEPARENT")); tp != "" {
			sdkReq.TraceContext = &sdk.TraceContext{
				Traceparent: tp,
				Tracestate:  strings.TrimSpace(getenv("TRACESTATE")),
			}
		}
	}
	rtCtx, rt, err := sdkotel.BootstrapCollector(ctx, sdkotel.CollectorConfig{
		ServiceName:            collector.ServiceName,
		ServiceVersion:         collector.ServiceVersion,
		Component:              "collector",
		RuntimeRole:            "collector",
		LogWriter:              stderr,
		DisableGlobalProviders: tdeps.disableGlobalProviders,
	}, sdkReq)
	if err != nil {
		logBootstrapError(ctx, stderr, "collector.telemetry_bootstrap_failed", "bootstrap collector telemetry failed", "invalid_otlp_config")
		return ctx, nil
	}
	if tdeps.spanProcessor != nil {
		rt.TracerProvider.RegisterSpanProcessor(tdeps.spanProcessor)
	}
	return rtCtx, rt
}

// logSummary emits one canonical structured JSON log record to stderr via
// the bootstrapped telemetrycontract logger. It carries counts and bounded
// identifiers only: never a token, URL, or provider body.
func logSummary(ctx context.Context, logger *slog.Logger, result sdk.Result) {
	failureClass := ""
	warningCount := 0
	for _, status := range result.Statuses {
		if status.FailureClass != "" {
			failureClass = status.FailureClass
		}
		warningCount += status.WarningCount
	}
	attrs := []any{
		telemetrycontract.EventAttr("collector.claim_completed"),
		slog.String("state", securityalert.BoundedState(string(result.State))),
		slog.Int("fact_count", len(result.Facts)),
		slog.Int("warning_count", warningCount),
	}
	if failureClass != "" {
		attrs = append(attrs, telemetrycontract.FailureClassAttr(securityalert.BoundedFailureClass(failureClass, "unknown")))
	}
	logger.InfoContext(ctx, "collector claim completed", attrs...)
}

func logBootstrapError(ctx context.Context, stderr io.Writer, event, msg, reason string) {
	b, bErr := telemetrycontract.NewBootstrap(collector.ServiceName)
	if bErr != nil {
		return
	}
	tracedCtx := sdkotel.ExtractTraceContextFromEnv(ctx)
	logger := telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", stderr)
	logger.ErrorContext(tracedCtx, msg,
		telemetrycontract.EventAttr(event),
		slog.String("reason", reason),
	)
}

// maxResultBytes extracts limits.maxResultBytes from the activation config.
func maxResultBytes(config map[string]any) int {
	if config == nil {
		return 0
	}
	raw, ok := config["limits"]
	if !ok || raw == nil {
		return 0
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return 0
	}
	var lim struct {
		MaxResultBytes int `json:"maxResultBytes"`
	}
	if json.Unmarshal(b, &lim) != nil {
		return 0
	}
	return lim.MaxResultBytes
}

// dropTelemetryOverCap drops Result.Telemetry when the marshaled result
// would exceed limits.maxResultBytes, logging a bounded WARN.
func dropTelemetryOverCap(result sdk.Result, update *scopecursor.Update, capBytes int, stderr io.Writer, rt *sdkotel.CollectorRuntime) sdk.Result {
	if capBytes <= 0 || result.Telemetry == nil {
		return result
	}
	payload, err := scopecursor.MarshalResult(result, update)
	if err != nil || len(payload) <= capBytes {
		return result
	}
	result.Telemetry = nil
	if rt != nil && rt.Logger != nil {
		rt.Logger.Warn("telemetry dropped: result exceeds max_result_bytes",
			telemetrycontract.EventAttr("collector.telemetry_dropped_result_cap"),
			slog.String("reason", "result_cap"),
			slog.Int("max_result_bytes", capBytes))
	} else if stderr != nil {
		_, _ = fmt.Fprintln(stderr, `{"event":"collector.telemetry_dropped_result_cap","reason":"result_cap"}`)
	}
	return result
}
