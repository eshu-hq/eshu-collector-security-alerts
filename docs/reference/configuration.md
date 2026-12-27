# Configuration

Start by copying [config.example.yaml](../../config.example.yaml) from the repository root. That file is the canonical, commented example, so this page explains it rather than repeating it. If the two ever disagree, believe the example file and tell us.

The file has three parts. `host` names the job identity Eshu plans, `process` says how Eshu starts the binary, and `config` holds this collector's own settings. One activation serves one feed: `config.targets` holds exactly one target, and that target's `scope_id` must equal `host.scope.id` (the claim scope). A target naming any other scope fails the whole activation as terminal `invalid_config.target_scope_mismatch`, because it would otherwise be silently never collected. To collect a second repository, add a second activation with its own instance ID and scope.

| Target key | Meaning |
| --- | --- |
| `provider` | `github_dependabot` (the only provider) |
| `scope` | `repository` (default) or `org` for an organization-wide read |
| `scope_id` | The claim scope this target serves; part of every stored fact key, so choose it once and keep it. Scope IDs carrying shard or retirement markers are refused, since the host plans those, never this collector |
| `repository` / `organization` | The `owner/repo` to read, or the organization login for an `org` target |
| `auth_mode` | `token_env` (default) or `host_minted`. See Credentials below |
| `token_env` | For `token_env` targets: name of the environment variable holding the GitHub token |
| `allowed_repositories` | The only repositories this target may read; anything else is refused. May be empty for an `org` target with `enumerate_organization_repositories: true` |
| `enumerate_organization_repositories` | `org` targets only: discover the fan-out set from the organization alert window instead of a static allowlist. Defaults to false; without it an empty allowlist fails closed |
| `max_fanout_repositories` | `org` targets only: most per-repository follow-up reads per claim after a truncated org read. Zero selects the default (100); the satellite refuses values above 1000 |
| `fanout_rotation_seconds` | `org` targets only: how long one fan-out window stays current when the fan-out set is larger than `max_fanout_repositories`. Zero selects 3600; allowed range 60 to 604800. Set it to the claim cadence. See Resumable fan-out below |
| `dependabot_states` | Dependabot alert states to collect: any of `open`, `fixed`, `dismissed`, `auto_dismissed`. Empty selects all four; an unknown state fails closed as `invalid_config`. Facts record the filter in `collection_state_filter` |
| `code_scanning_alerts` | `true` opts the target into GitHub code scanning collection (`security_alert.code_scanning_alert` and `security_alert.scanning_coverage`). Defaults to false. The token needs `Code scanning alerts: Read-only` access |
| `secret_scanning_alerts` | `true` opts the target into metadata-only GitHub secret scanning collection (`security_alert.secret_scanning_alert` and `security_alert.scanning_coverage`). Defaults to false. The token needs `Secret scanning alerts: Read-only` access. Raw secret values are never requested or emitted |
| `api_base_url` | GitHub API address, default `https://api.github.com` |
| `repository_alert_limit`, `max_pages` | Most alerts to return per page (`1` to `100`; omitted or `0` selects default `100`); most pages to fetch per read (`1` to `100`; omitted or `0` selects default `10`) |
| `source_uri` | Optional provenance address recorded on facts |

`config.limits` carries the shared host-level caps (`maxRecordsPerClaim`, `maxPayloadBytes`, `maxResultBytes`, `claimTimeoutSeconds`), and the host enforces them. One practical note: a large organization read can pass the host's default 4 MiB output cap, so raise `process.stdout_limit_bytes` together with your per-claim expectations, as the example does.

Unknown config keys are rejected. A bad activation fails the claim as terminal `invalid_config` before any GitHub contact, with a bounded reason attached to the failure class, for example `invalid_config.target_scope_mismatch` or `invalid_config.missing_host_token`. Anything that matches on the failure class should match the prefix `invalid_config`, not the exact string.

## Credentials

Secrets never go in the config file. Two credential shapes are served, and they never mix on one target.

With `token_env` (the default), you use a static GitHub token such as a personal access token. `token_env` names an environment variable the worker process already has, so `token_env: GITHUB_TOKEN` means "read the token from the variable called `GITHUB_TOKEN`." It's resolved once when the claim is parsed and sent as `Authorization: Bearer`.

With `host_minted`, the host mints a fresh GitHub App installation token per claim and delivers it at the top level of the config as `host_github_app_token: {token, scope_id}`. Leave `token_env` and every `github_app_*_env` entry empty. A missing, empty, or wrong-scope stanza fails closed as terminal `invalid_config` before any GitHub contact. Because the token is fresh each claim, an expired-token answer stays retryable (the next claim mints anew), while a static token failure is terminal until a person rotates it.

Direct `github_app` targets aren't served by this binary. Minting installation tokens is host-owned and no mint callback crosses the request boundary, so such a target fails at config parse. Use `host_minted` for GitHub App setups. Either way, token values never appear in facts, logs, or status messages. Errors name the variable or key, never the value.

### Host scope cursor

The host may deliver a top-level `host_scope_cursor` object in the config. The key is stripped before the strict target decode, and a malformed or oversized value never fails the claim: it fails open to a full collection and writes one bounded `ignored_invalid` line on stderr with a closed reason token.

A valid cursor lets a claim report `unchanged` with zero facts, in two ways:

- **Per-page HTTP 304.** When the last full emission read every enabled alert family (Dependabot, plus code and secret scanning when enabled) as one complete page below the page bound, the cursor stores each endpoint's `ETag`. The next claim sends them as `If-None-Match`. If every enabled family answers 304, the claim is unchanged. If only some do, the claim re-reads the whole target without validators. A first-page `ETag` never stands for a multi-page scope, because a dismissal can sit on a later page.
- **Canonical digest.** Every other clean claim completes the full bounded read and compares its freshness digest to the stored `cursor_value`. The digest covers every alert's state, dismissal and fix timestamps, so a dismissal on any page changes it.

The cursor is only trusted when its `config_fingerprint` (a SHA-256 of the effective non-secret target configuration, never a token) and `digest_version` (`secalert-cursor-v1`) match, and the last full emission (`full_at`) is under 24 hours old. Past 24 hours the claim emits in full whatever the digest or a 304 says.

A `partial` result, a `complete` result with any warning (a skipped alert, an unavailable scanning surface), an empty freshness digest, or an out-of-bounds cursor update fallback emits an explicit unconfirmed sentinel advance (`cursor: {cursor_value: "security-alerts-unconfirmed"}`, with `hold` omitted/false and `etag`, `serial`, `watermark_at`, and `metadata` cleared). Because Eshu core overwrites the active generation on committed `partial` and degraded `complete` results, advancing to `security-alerts-unconfirmed` clears any prior validators and guard metadata so the next claim always performs an unconditional read and emits in full instead of confirming a stale cursor as `unchanged` (a stored `security-alerts-unconfirmed` cursor never sends `If-None-Match` and never matches as `unchanged`, even if tampered with metadata or an `etag`). A retryable or terminal result never carries a cursor. The cursor holds only the digest (or sentinel), packed validators, and guard metadata; it never holds a URL, token, or provider body. Each committed or unchanged claim writes one `scope_cursor` decision line on stderr (`miss`, `advanced`, `unchanged`, `backstop_forced`); a malformed host cursor adds an `ignored_invalid` line before it. Retryable and terminal claims emit no `scope_cursor` decision line unless a malformed `host_scope_cursor` was ignored after config parse (in which case only `ignored_invalid` is written).

### Minimum GitHub permissions

This collector only issues `GET` requests (with `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2022-11-28`) and never writes to GitHub. Grant only the read-only permissions for the surfaces you enable:

| Surface | Config toggle | Endpoints read | Fine-grained PAT / GitHub App (read-only) | Classic PAT scope |
| --- | --- | --- | --- | --- |
| Dependabot alerts | Always enabled | `GET /repos/{owner}/{repo}/dependabot/alerts`, `GET /orgs/{org}/dependabot/alerts` | `Dependabot alerts: Read-only` | `security_events` (or `public_repo` for public repos) |
| Code scanning alerts | `code_scanning_alerts: true` | `GET /repos/{owner}/{repo}/code-scanning/alerts`, `GET /orgs/{org}/code-scanning/alerts` | `Code scanning alerts: Read-only` | `security_events` (or `public_repo` for public repos) |
| Secret scanning alerts | `secret_scanning_alerts: true` | `GET /repos/{owner}/{repo}/secret-scanning/alerts?hide_secret=true`, `GET /orgs/{org}/secret-scanning/alerts?hide_secret=true` | `Secret scanning alerts: Read-only` | `security_events` (or `repo` for private repos) |

A surface GitHub reports as disabled, unlicensed, or absent (`404` or a disabled-surface `403`) is recorded as a warning rather than failing the claim, whereas a credential lacking the required permission fails the claim as `auth_denied`.

## Time and size limits

Eshu gives each claim a deadline. The collector stops starting new GitHub calls shortly before it (the smaller of 2 seconds or 5% of the time left) and returns `retryable` with failure class `claim_deadline_exceeded` and no facts, instead of being killed mid-request or storing a half-finished read. A claim that arrives with no time left fails the same way at once, before any GitHub call.

Read size is bounded by `repository_alert_limit` and `max_pages` (default 10 pages per read, so 1000 alerts per endpoint at the default page size), and for organization targets by a cap of `max_fanout_repositories` follow-up repository reads per claim (default 100). Each enabled scanning surface adds one bounded org read of up to `max_pages` pages and, when that read is truncated, its own per-repository fan-out. One claim therefore sends at most `max_pages x (1 + bound) x (1 + enabled_scanning_surfaces)` provider page requests, where `bound` is the effective `max_fanout_repositories`. Repositories past a cap keep their facts with a note that coverage was cut short, and the run reports `partial` where the code marks it so.

## Complete generations and warnings

A claim that read every enabled surface to the end returns `complete` and sets `trusted_deletion` on its generation, attesting that an empty or shrunken successor is legitimate. Any read gap (a page bound, a fan-out cap or failure, a truncated org window) returns `partial` without that attestation. If an enabled scanning surface is reported unavailable (`code_scanning_unavailable` or `secret_scanning_unavailable`), the claim still returns `complete` with a warning status, but `trusted_deletion` is withheld so a transient licensing or permission response cannot wipe prior facts for that surface.

Some exclusions are deterministic rather than read gaps, so they keep a complete run complete and ride on a separate warning status instead:

| Warning reason | Meaning |
| --- | --- |
| `unsupported_package_ecosystem` | A Dependabot alert in an ecosystem with no supported package identity (for example GitHub Actions) was skipped. Every other alert still emits |
| `invalid_package_identity` | A Dependabot alert whose package name breaks its ecosystem's rules (for example a Maven name without `group:artifact`) was skipped |
| `invalid_code_scanning_alert`, `invalid_secret_scanning_alert` | A scanning alert missing its required rule ID or secret type was skipped |
| `code_scanning_unavailable`, `secret_scanning_unavailable` | The provider reported the surface absent, disabled, or unlicensed for the target. No facts for that surface this claim |

The diagnostic line on stderr lists the warning reasons and counts; it never names a repository, package, URL, or credential.

## Secret scanning is metadata only

Secret scanning facts carry the detector (`secret_type`, `secret_type_display_name`), validity, resolution, state, timestamps, the first commit location (path, line and column bounds, commit SHA), and a cleaned alert URL. The collector requests every page with `hide_secret=true`, decodes the provider response into a type that declares no raw-secret, snippet, or comment field, and builds the payload only through the shared fact-schema encoder. Validity and resolution values outside their closed sets are dropped, never echoed. Tests plant a raw-secret canary in every provider field and assert it never appears in facts, anchors, statuses, warnings, logs, or errors.

## Allowlist-free organization collection

An `org` target with `enumerate_organization_repositories: true` collects the whole organization without hand-listing `allowed_repositories`. The fan-out repository set is discovered from the organization alert window: only repositories owned by the target organization are admitted, window alerts from any other owner are dropped, and a non-empty `allowed_repositories` still acts as a further filter. Repository scope ignores the flag, and an `org` target without both the flag and an allowlist keeps failing closed.

Because the window only names repositories that have alerts, follow-up reads enrich rather than census: one bounded per-repository read per discovered repository (in deterministic sorted order) after a truncated org read. Each surface fans out independently over the repositories discovered from its own window. `max_fanout_repositories` raises the per-claim bound past the default 100 (up to 1000); one claim sends at most `max_pages x (1 + bound) x (1 + enabled_scanning_surfaces)` provider page requests (see the size-limits section above; with both code and secret scanning enabled, up to `max_pages x 3 x (1 + bound)`), so size the bound against the claim deadline and the GitHub rate-limit budget. Repositories past the bound keep their org-window facts with the `org_repository_fanout_cap_reached` reason, the run reports `partial` with a warning, and each repository's outcome (`complete`, `truncated`, `skipped_cap`, `failed`, `rate_limited`, `stopped`, `alerts_disabled`) is recorded on the fanout telemetry seam. The discovered set is enumerated in sorted order and the generation digest commits it, and every skipped repository's facts carry its repository identity with the reason. A truncated org window itself keeps the run `partial` with a warning even when every discovered repository reads complete, because repositories past the window are never discovered.

## Resumable fan-out

When the fan-out set is larger than `max_fanout_repositories`, the set is split into aligned windows of that size and each claim reads one window instead of restarting at the first repository. The collector stores nothing, so the cursor is derived from the clock: one window stays current for `fanout_rotation_seconds`, and the next period moves to the next window. Retries inside one period re-read the same window, so a retried claim is idempotent. Each cycle of windows visits every window once, starting from an offset hashed from the scope and the cycle, so a claim cadence that is a multiple of the rotation period cannot lock onto a subset of windows. Every repository past the bound gets its own read within at most two cycles. Repositories outside the current window keep their org-window facts with the `org_repository_fanout_cap_reached` reason, and the run stays `partial`.
