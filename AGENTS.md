# AGENTS.md

Repo-specific rules for agents working in eshu-collector-security-alerts.

## What this repo is

A standalone, read-only GitHub security-alert collector for Eshu. One bounded
collector-sdk Request goes in on stdin, bounded GitHub REST `GET` reads happen
(Dependabot alerts, plus opt-in code scanning and metadata-only secret
scanning), and one SDK Result of `security_alert.*` facts comes out on stdout.
It never writes to GitHub.

## Hard rules

- Published SDK modules only: `github.com/eshu-hq/eshu-sdk/collector`,
  `github.com/eshu-hq/eshu-sdk/factschema`, `github.com/eshu-hq/eshu-sdk/otel`,
  `github.com/eshu-hq/eshu-sdk/runtimecontract`, plus
  `go.opentelemetry.io/otel`, `gopkg.in/yaml.v3`, the standard library, and
  this module's own packages. Never import Eshu core
  (`github.com/eshu-hq/eshu`) or another collector
  (`github.com/eshu-hq/eshu-collector-*`). `boundary_test.go` enforces this;
  keep its allowlist strictly in sync when dependencies change.
- Zero `replace` directives in `go.mod`, ever. Use published proxy versions.
- Never lower the coverage floor (`COVERAGE_FLOOR` in `Makefile`, mirrored in
  `.github/workflows/ci.yml`). Never exceed 500 lines in any Go file.
- Secret scanning is metadata only: requests pin `hide_secret=true`, and no
  raw secret value, matched-content snippet, free-text comment, API token,
  credential-bearing URL, or provider body may reach facts,
  `Result.Telemetry`, logs, or span attributes. Never weaken
  `securityalert/secret_canary_test.go`; when you add a telemetry surface,
  extend the canary coverage to it.
- Stdout is exactly one JSON `collector.Result` (plus the additive top-level
  `cursor` object on committed claims). Canonical logging is JSON on stderr
  through the `BootstrapCollector` logger (`rt.Logger`); the bounded
  diagnostic lines share that stream only.
- Metrics keep the manifest prefix `eshu_dp_security_alert_` with bounded,
  closed-set labels only. Spans are `security_alert.observe` and
  `security_alert.fetch` with bounded attributes only. See
  `docs/reference/telemetry.md`.
- The host owns the scope cursor: committed partial or degraded results
  advance to the `security-alerts-unconfirmed` sentinel, never to a clean
  digest and never `hold: true`. Cursor wire types come from
  `github.com/eshu-hq/eshu-sdk/collector/scopecursor`; do not re-vendor them.
- `manifest.yaml` is the source of truth for emitted fact kinds, the metrics
  prefix, and the version. Change it together with `contract.go`,
  `docs/architecture/README.md`, and `docs/reference/facts.md`.
- Every non-test Go package keeps a `doc.go`.
- Zero AI attribution in commits, comments, or docs. Zero tracker links or
  issue references in committed files; keep that context in the PR
  description instead.
- Tests use synthetic fixtures only; never commit real GitHub payloads,
  account identifiers, or credentials.

## Workflow

- Read `docs/` and the entry point (`cmd/collector/main.go`) before editing
  handlers or domain logic. Trace entry point, phase ordering, data
  dependencies, and how consumers re-trigger before any edit.
- Test-driven: reproduce with a failing test first, then fix. Run `make ci`
  (lint, test, race, coverage floor, tidy diff, 500-line cap) before pushing.
- Branch from `main`; never push to `main` directly.
