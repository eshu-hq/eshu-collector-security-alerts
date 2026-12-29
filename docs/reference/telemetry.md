# Telemetry

This collector uses the hybrid short-lived collector telemetry model from
`github.com/eshu-hq/eshu-sdk/otel`: the command calls `BootstrapCollector`
once per claim, records the six `eshu_dp_security_alert_*` metrics on
OpenTelemetry instruments, exports them as live deltas in
`collector.Result.Telemetry` for host-side cumulative replay, flushes bounded
OTLP spans on shutdown, and writes canonical JSON logs to stderr. Stdout
carries exactly one JSON `collector.Result` document (plus the additive
top-level `cursor` object on committed claims) and nothing else.

## Bootstrap

`cmd/collector` decodes the host Request, then calls
`sdkotel.BootstrapCollector` with:

- `ServiceName: "eshu-collector-security-alerts"` and the manifest version as
  `ServiceVersion`.
- `LogWriter` set to stderr (never stdout).
- An SDK `collector.Request` carrying the claim, contract, config, and the
  W3C trace context (`Request.SDKRequest()`).

W3C trace context extraction, in order:

1. `request.trace_context.traceparent` / `.tracestate` from the host Request
   (`Request.TraceContext`).
2. The `TRACEPARENT` / `TRACESTATE` environment variables, for hosts on
   legacy protocols whose strict request decoders do not carry
   `trace_context`. The command reads these through its injectable getenv and
   hands them to `BootstrapCollector`, which also performs the same
   environment fallback internally.

The bootstrapped `Meter`, `Tracer`, and canonical `Logger` are passed into
`Handler` (`Handler.Meter`, `Handler.Tracer`, `Handler.Logger`). After
`HandleWithCursor` returns, the command snapshots the in-process metrics with
`rt.CollectTelemetry` (with a cancellation-detached context),
attaches it as `result.Telemetry`, shuts the runtime down with the bounded,
non-fatal OTLP flush timeout (500 ms default), and writes the Result to
stdout.

Telemetry bootstrap is non-fatal: if `BootstrapCollector` fails, the claim
still runs and the Result simply carries no `Telemetry`.

## Metrics

All six metrics live under the manifest prefix
`eshu_dp_security_alert_` (`manifest.yaml`
`spec.telemetry.metricsPrefix`, `collector.MetricsPrefix`,
`securityalert.MetricsPrefix`). Five are OTEL `Int64Counter` instruments;
`fetch_duration_seconds` is a `Float64Histogram` because `Result.Telemetry`
carries counter and histogram deltas only. The names match the in-tree
producer's core-owned instruments, so host-side replay lands on the same
series.

| Metric | OTEL instrument | Labels | Meaning |
| --- | --- | --- | --- |
| `eshu_dp_security_alert_provider_requests_total` | counter | `provider`, `status_class` | Provider security-alert requests by provider and bounded status class (`success` or a closed failure class such as `auth_denied`, `rate_limited`, `retryable`, `terminal`). Recorded once per collection. |
| `eshu_dp_security_alert_fetch_duration_seconds` | histogram (s) | `provider`, `status_class` | Security-alert fetch latency in seconds for the same observations. |
| `eshu_dp_security_alert_rate_limited_total` | counter | `provider` | Provider requests that ended rate limited. |
| `eshu_dp_security_alert_facts_emitted_total` | counter | `provider`, `kind` | Source facts emitted by provider and fact kind. |
| `eshu_dp_security_alert_truncated_reads_total` | counter | `provider`, `operation` | Provider reads that hit `max_pages` before the provider stream ended, by closed endpoint operation (`list_repo_alerts`, `list_org_alerts`, plus the code/secret scanning repository and organization variants). |
| `eshu_dp_security_alert_org_fanout_repositories_total` | counter | `provider`, `outcome` | Allowlisted repositories handled by the per-repository fan-out after a truncated org read, by closed outcome (`complete`, `truncated`, `failed`, `alerts_disabled`, `rate_limited`, `skipped_cap`, `stopped`). |

Label values are closed-set allowlists per label (`provider`, `status_class`,
`kind`, `operation`, `outcome`): any value outside its explicit allowlist —
including charset-valid values such as a repository or organization name —
records as `unknown`, so an unexpected value can never create a new
high-cardinality or leaky series. Labels never carry a repository,
organization, URL, token, or provider body.

## Spans

- `security_alert.observe` — one root span per `Handler.HandleWithCursor`
  call. Attributes: `collector_kind`, plus at completion `state`,
  `failure_class`, and `fact_count`. Status is `Error` with the bounded
  failure class as the description on failure.
- `security_alert.fetch` — one child span per collection (the bounded
  provider reads behind one claim). Attributes: `collector_kind` and
  `fact_count`. Status is `Error` (`collect_failed`) when the collection
  fails.

Spans never carry URLs, repository or organization names, API tokens, raw
secret values, matched-content snippets, or free-text provider comments.

## Logs

Canonical JSON log lines are written by
`telemetrycontract.NewLogger` (via `rt.Logger`) to **stderr only**. Each line
carries the canonical fields, including:

- `timestamp`, `severity_text`, `severity_number`, `message`
- `service_name` (`eshu-collector-security-alerts`), `service_namespace`
  (`eshu`), `component` (`collector`), `runtime_role` (`collector`)
- `trace_id` / `span_id` when a span is active (the extracted host trace)

Two records are emitted per claim:

- `security_alert claim handled` (from `Handler`): `state`, `failure_class`,
  `fact_count`, `duration_ms`.
- `collector claim completed` (from the command, event
  `collector.claim_completed`): `state`, `fact_count`, `warning_count`, and
  `failure_class` when the claim failed.

The bounded diagnostic JSON lines (failure, warning, and `scope_cursor`
decision lines) share the same stderr stream for local runs; the host keeps
only a byte count of stderr, so the durable operator signals are the
`Result.Telemetry` deltas and the result's failure class.

## Environment variables

| Variable | Effect |
| --- | --- |
| `TRACEPARENT`, `TRACESTATE` | W3C Trace Context fallback when the Request has no `trace_context`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP endpoint for span export. Unset means no OTLP export; `Result.Telemetry` still carries the metric deltas. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc` (default) or `http/protobuf`. |
| `OTEL_EXPORTER_OTLP_INSECURE` | `true` disables TLS for a bare `host:port` OTLP endpoint. |
| *(named by `config.token_env`)* | The GitHub API token itself. Read for API auth only; never logged, traced, or recorded as a label. |

## Redaction guarantees

`securityalert/secret_canary_test.go` proves raw secret values, snippets, and
free-text comments never appear in emitted facts, warnings, or error chains.
The telemetry tests (`securityalert/metrics_otel_test.go`,
`telemetry_test.go`, `cmd/collector/telemetry_test.go`) extend the same line
to `Result.Telemetry`, canonical stderr logs, and span names, attributes, and
status: metric labels and span/log attributes use only the closed-set tokens
listed above, and the SDK `Telemetry` validator additionally rejects
sensitive label keys and secret-shaped label values before the Result leaves
the process. Secret scanning stays metadata only (`hide_secret=true`); no
raw secret value is ever requested, held, or emitted on any surface.
