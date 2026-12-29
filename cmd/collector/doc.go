// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command collector is the Eshu security-alert collector entrypoint. With
// no arguments (or --sdk-stdio) it serves one claim: it reads one
// collector-sdk/v1alpha1 request from stdin and writes one result to
// stdout. With the seed subcommand it writes its own binary and manifest
// into a directory so an init container can install the component without
// a shell.
//
// Telemetry runs through eshu-sdk/otel BootstrapCollector: it joins the
// host W3C traceparent (request trace_context, then TRACEPARENT/TRACESTATE
// env), records the eshu_dp_security_alert_* metrics for
// sdk.Result.Telemetry, exports bounded OTLP spans, and logs canonical JSON
// to stderr only, so stdout remains pure JSON collector.Result. See
// docs/reference/telemetry.md.
package main
