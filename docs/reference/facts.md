# Fact kinds

This table mirrors the `emittedFacts` list in [manifest.yaml](../../manifest.yaml). "Mirrors" matters: the manifest is the source of truth, and this page explains it in friendlier words. If you change one, update the other in the same change so they never drift apart.

Every kind below sits at schema `1.0.0` with confidence `reported`, meaning the source said so and Eshu hasn't checked it directly. Every fact carries where it came from: source system, scope, generation, a stable key, a cleaned source address, and a source record ID.

| Fact kind | One fact describes |
| --- | --- |
| `security_alert.repository_alert` | one Dependabot alert on one repository |
| `security_alert.code_scanning_alert` | one code scanning alert on one repository: rule ID and name, rule and security severity, CWE IDs, tool name and version, file path with line and column range, ref, commit, state, dismissal reason, timestamps, and a cleaned URL |
| `security_alert.secret_scanning_alert` | one secret scanning alert on one repository, metadata only: secret type and display name, validity, resolution, state, bypass and leak flags, first commit location, timestamps, and a cleaned URL. Never the secret value, a snippet, or a comment |
| `security_alert.scanning_coverage` | one coverage verdict for one scanning surface (code scanning or secret scanning, named by alert kind and provider) in one generation: whether the read was proven complete or incomplete, whether it was truncated, how many pages were fetched, bounded reasons when incomplete, the freshness class, and how many alerts of that surface the generation emitted — so a surface that read to the end and found nothing still leaves evidence, while an unavailable or cut-short surface never looks empty |

Web addresses are cleaned before anything leaves the collector (scanning alert URLs also lose their query string and fragment). Dependabot facts note how complete their read was (for example, whether paging or the organization follow-up was cut short) and which alert states were requested. Scanning facts carry exactly the declared contract fields and nothing else, including the same collection coverage note per surface (with `collection_state_filter: all`, since scanning reads are unfiltered), and the generation carries a freshness digest so Eshu can spot duplicate work.

All of these kinds belong to Eshu core, so the host refuses them without a producer grant (written permission for this component to publish that kind). Eshu core issues grants. This repository mints none.

For the story behind the table, including a worked example from the test fixtures, see [concepts](../concepts/README.md).
