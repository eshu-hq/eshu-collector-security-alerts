# Diagrams

Every diagram for this collector lives on this page, so we never end up with three slightly different copies of the same picture. Other pages link here instead of redrawing anything. Each picture comes with a plain-words version right underneath it, for screen readers and for anyone reading in a terminal.

## System context

Where this collector sits, and what it talks to.

```mermaid
flowchart LR
  A["GitHub Dependabot, code scanning, and secret scanning alerts"] --> B["This collector"] --> C["Eshu host process"] --> D["Eshu core"]
```

In words: GitHub Dependabot, code scanning, and secret scanning alerts feed this collector, the collector hands its result to the Eshu host process, and the host passes checked facts on to Eshu core. The collector never talks to Eshu's database directly. Everything it knows leaves through that one result.

## Claim lifecycle

What happens between Eshu asking and Eshu storing.

```mermaid
sequenceDiagram
  participant H as Eshu host
  participant C as This collector
  participant S as GitHub API
  H->>C: one claim on stdin
  C->>S: list the target feed's alerts
  S-->>C: alert pages
  C-->>H: facts, or a failure class
  H->>H: validate and commit
```

In words: the host starts the collector for one claim and sends one bounded request on stdin. The collector does its one bounded read, turns the answer into facts (or into a failure class explaining why it couldn't), and writes one result to stdout. The host then validates and commits, and the collector process is done.

## Deployment and seed

How the binary gets from a published image into a component folder the host can run.

```mermaid
flowchart LR
  A["Published image (one static binary)"] --> B["collector seed --dest /component"] --> C["/component/collector plus manifest.yaml"] --> D["Eshu host runs one claim at a time"]
```

In words: the published image holds a single static binary and nothing else. Running it with `seed` copies that binary into the component folder as `collector` (mode 0755) and writes `manifest.yaml` beside it, stamping in the exact image reference when you pass one. After that, the Eshu host runs the seeded binary claim by claim, as shown in the lifecycle above.

## Auth and permissions

How credentials reach GitHub's read-only alert endpoints without leaving secrets in facts or logs.

```mermaid
flowchart LR
  TOK["token_env or host_minted App token"] -->|"Authorization: Bearer"| C["This collector (GET only)"]
  C -->|"Dependabot / Code / Secret (hide_secret=true)"| GH["GitHub REST API"]
  GH -->|"metadata-only alert pages"| C
  C -->|"facts (no secrets/snippets)"| H["Eshu host (producer grants)"]
```

In words: a static token from `token_env` or a per-claim `host_minted` GitHub App token authenticates read-only `GET` requests to GitHub's Dependabot, code scanning, and metadata-only secret scanning (`hide_secret=true`) endpoints. Raw secret values, snippets, and tokens never enter facts, logs, or errors. The host admits the 4 emitted fact kinds only with matching core producer grants (`grant.example.json`).
