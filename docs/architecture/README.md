# Architecture

## Where it sits in Eshu

This collector is a satellite. It runs outside Eshu core, as its own little program, and the two meet at exactly one narrow seam: the host starts it per claim, talks `collector-sdk/v1alpha1` over stdin and stdout, and takes responsibility for everything after the result comes back. The [system context diagram](../diagrams/README.md#system-context) shows that seam, and the [claim lifecycle](../diagrams/README.md#claim-lifecycle) shows a single exchange across it.

That narrowness is the point. The collector can be wrong, slow, or downright broken, and the worst it can do is fail a claim. It can't write to Eshu's stores, because nothing here knows how.

## Host scope cursor

The host owns durable cursor storage and may inject a scope's snapshot under `config.host_scope_cursor`. The binary calls `Handler.HandleWithCursor` and writes an additive top-level `cursor` object beside `complete`, `partial`, and `unchanged` results (never on `retryable` or `terminal` results). `Handler.Handle` delegates to `HandleWithCursor` and discards the returned cursor update, so a matching cursor collapses to `unchanged` while the update is dropped; cursor-aware callers must call `HandleWithCursor`.

- **Clean complete claims** advance `cursor_value` to the canonical freshness digest (with `config_fingerprint`, `digest_version`, and `full_at` guard metadata, plus per-family `ETag` validators bound to that digest when every enabled family fits in one complete page). Subsequent claims within the 24-hour backstop short-circuit to `unchanged` with zero facts via HTTP 304 or digest match.
- **Committed partial or degraded complete claims** (warning status or reason, empty freshness digest, or an out-of-bounds cursor update fallback) advance the cursor to the explicit unconfirmed sentinel `security-alerts-unconfirmed` (`hold` omitted/false, `etag`/`serial`/`watermark_at`/`metadata` cleared) instead of `hold: true`. That causes the host to clear prior validators and guard metadata so the next claim skips `If-None-Match` and emits in full instead of confirming a stale cursor while the graph sits on degraded data. A stored `security-alerts-unconfirmed` cursor never sends `If-None-Match` and never matches as `unchanged`.
- **Stderr diagnostics** write one bounded `scope_cursor` decision line (`miss`, `advanced`, `unchanged`, `backstop_forced`) on committed or unchanged claims, preceded by `ignored_invalid` when a malformed `host_scope_cursor` failed open. Retryable and terminal claims emit no `scope_cursor` decision line unless `ignored_invalid` was logged after config parse.

## What it's made of

The producer package is `securityalert/`: it holds the GitHub client, the envelope builder that turns an alert into a fact, identity and stable-key derivation, and address cleanup. `cmd/collector` is the entry point and the seed command. The collector gets no database, graph, queue, lease, or workflow handle. The host builds the final fact envelope, checks the result, owns claims and commits, and also checks permission to publish. The collector carries no authorization material and does no permission check of its own. The four fact kinds (`security_alert.repository_alert`, `security_alert.code_scanning_alert`, `security_alert.secret_scanning_alert`, `security_alert.scanning_coverage`) belong to Eshu core, so publishing needs a producer grant at scope `security_alert` for each kind the activation emits, for example `eshu component grant dev.eshu.collector.security-alerts --version 0.3.1 --kind security_alert.secret_scanning_alert --schema-version 1.0.0 --scope security_alert`. This repository never mints a grant.

## Tech stack

The binary is a static, pure-Go build. The [Dockerfile](../../Dockerfile) compiles `./cmd/collector` with `CGO_ENABLED=0` and `-trimpath` on `golang:1.26.12-alpine`, then copies the result onto a distroless static base (`gcr.io/distroless/static-debian12:nonroot`) with no shell and no package manager. It runs as user `65532`, and the entrypoint serves one claim from stdin by default (`--sdk-stdio`), with `seed --dest DIR` as the self-install path an init container uses.

## Versions it pins

Exact versions from `go.mod`. Please don't substitute another SDK line.

| Module | Version |
| --- | --- |
| Go | `1.26.12` |
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.6.1` |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.4.0` |
| `github.com/eshu-hq/eshu-sdk/otel` | `v0.1.0` |
| `github.com/eshu-hq/eshu-sdk/runtimecontract` | `v0.6.1` |
| `go.opentelemetry.io/otel` | `v1.48.0` |
| `gopkg.in/yaml.v3` | `v3.0.1` |

The component ID is `dev.eshu.collector.security-alerts`, version `0.3.1`, collector kind `security_alert`. It declares support for Eshu core `>=0.1.1 <0.2.0`, speaks `collector-sdk/v1alpha1` over the process adapter, and names the `security_alert_reconciliation` reducer phase as its consumer contract, all recorded in [manifest.yaml](../../manifest.yaml). Check that range against your core version before enabling it. A mismatch makes the host refuse the component.
