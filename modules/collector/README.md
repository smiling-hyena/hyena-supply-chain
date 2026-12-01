# Collector

A library that holds the code that reads registries and the safety boundary for downloading originals. In continuous
operation, the `poll` and `collect` roles of `apps/worker` call this module. `packages/pipeline` is the single owner of
job state, leases and checkpoints. This module does not handle queues or the DB directly.

| File | What it does |
|---|---|
| `registry.py` | Reads change feeds (discovery) and looks up release metadata (resolution). It does not download originals |
| `criticality.py` | Validates a pinned OpenSSF Criticality CSV snapshot, loads it into memory and looks up exact GitHub repositories |
| `trust.py`, `provenance.py` | Cryptographically verify that npm and PyPI OIDC publish attestations match the registry hash, package and version |
| `policy.py`, `trusted_priority.py` | Lower the collection priority by 20 points when both a verified OIDC attestation and a Criticality score of 0.55 or higher hold |
| `fetch.py` | `fetch_artifact`: checks the two enabling keys, host, MIME type, size and SHA-256, then stores to `ArtifactStore` |
| `transport.py` | `PinnedHttpsTransport` and `SystemAddressResolver`, the HTTPS connection used in operation |
| `acceptance.py` | Computes checkpoint positions, splits npm versions, detects stale partials and computes artifact IDs |
| `upstream.py` | Validates registry event and artifact manifest JSON produced by an external collector against the `packages/contracts` models |

## Discovery and resolution (`registry.py`)

- **npm**: reads `replicate.npmjs.com/_changes` continuously with `since=<seq>`. It returns the highest `seq` read as
  the checkpoint, and the worker stores it in the `collector_checkpoints` table (`resumable`). Deletions, design
  documents, invalid names and duplicates are skipped, and the counts are recorded in the ledger.
  The checkpoint moves only **after every line read has been processed**: each line must either enter the queue or be
  recorded with the reason it was skipped. One read is 600 lines. An earlier version read five times the limit, took
  only as many as the limit, and moved the checkpoint to the end of what it had read, so most of the feed was dropped
  without any record.
- **npm triage (`triage.py`, `hyena-npm-triage-v2`)**: for each line read, the collector reads the abbreviated npm
  document (`application/vnd.npm.install-v1+json`) eight at a time, ranks the packages, and takes from the top within
  the processing limit of one collection. Only the abbreviated document is read, so no original is downloaded.
  - Shape ranking: 1. a dependency-confusion shape (unscoped name with major version 99 to 999), 2. a first
    publication (one version), 3. three versions or fewer, 4. the abbreviated document could not be read.
  - Established-package share: five slots of the limit (`HYENA_POD_NPM_ESTABLISHED_RESERVE`) are kept for
    established packages. Their order is: install script newly added in the latest version > has an install script >
    the rest (`hasInstallScript`). At most one package per organization (`@scope`) is taken at a time, and OS-specific
    native builds (`-darwin-`, `-linux-`, `-win32-` and so on) are limited to one per package group. Unused slots pass
    between the two shares.
  - Intermediate versions: for a package picked by shape, other versions published within the last 24 hours are also
    added, up to two per package (and up to one fifth of one collection's limit). Placeholder versions such as
    `0.0.0-stage` are left out.
  - Limitation: when more shape-ranked packages arrive than the limit allows, some are skipped because of the limit.
    Account-takeover releases are seen only through the established-package share.
  - Switch: `HYENA_POD_NPM_TRIAGE=0` (CLI `--npm-feed-order`) takes the first lines read up to the limit, as before.
    The checkpoint fix and the records stay as they are. `HYENA_POD_NPM_ESTABLISHED_RESERVE=N` (CLI
    `--npm-established-reserve`, default 5).
  - The collection log gets one `npm stream: read … triage {…}` line.
- **Passed-over name record** (`--passed-over-dir`, set automatically in the deployed pod): one
  `YYYY-MM-DD.jsonl.gz` file per day, kept for 30 days. The reasons are `deleted` (the registry took it down), `gone`
  (404), `unresolved` (picked, but the full document failed), `platform_sibling`, `scope_burst` and
  `over_budget:<shape>`. When cross-checking against external vulnerability databases, this separates "we never saw
  it", "we skipped it because of analysis capacity" and "we skipped it because of ranking".
- **PyPI**: reads both `pypi.org/rss/updates.xml` (new versions of existing packages) and `rss/packages.xml` (new
  packages), and splits the limit between the two feeds. The PyPI serial change log is not open to anonymous clients, so
  there is no position to resume from (`resumable: false`).
- **Resolution**: `resolve()` picks the file to fetch from the npm packument or the PyPI project JSON. PyPI prefers the
  sdist and falls back to a wheel. The npm `shasum` is SHA-1, so it is not used as the expected SHA-256, and
  `unpackedSize` is not used as the expected size because it is not the transfer size. The same document also yields the
  release history (`registry_context`, used as verdict evidence) and the publish time.
- The hosts that feeds are read from (`DISCOVERY_HOSTS`) and the metadata hosts (`METADATA_HOSTS`) are kept separate
  from the list of hosts originals are fetched from (`FetchPolicy.allowed_hosts`). Network reads are injected by the
  caller.

## OIDC and Criticality priority demotion

Setting `HYENA_CRITICALITY_SNAPSHOT` on the `poll` role makes the process load a pinned OpenSSF CSV snapshot at startup.
The CSV must have the columns `repo.url`, `default_score` and `collection_date`, and `.csv.gz` is also supported. If no
snapshot is set, no attestation lookup happens and the existing metadata score is used as is.

```text
HYENA_CRITICALITY_SNAPSHOT=/run/hyena/criticality/20250725_all.csv.gz
HYENA_CRITICALITY_DATASET_VERSION=20250725
HYENA_CRITICALITY_THRESHOLD=0.55
HYENA_TRUSTED_PUBLISHING_DEMOTION=20
HYENA_PRIORITY_UNKNOWN_SCORE=25
```

npm is verified with SLSA Sigstore DSSE and PyPI with the publish attestations of the Integrity API, both against an
offline trust root. The GitHub repository in the attestation is matched exactly against the Criticality snapshot, and 20
points are subtracted from `metadata_risk_score` only when the score is 0.55 or higher. If even one of hash, package,
version and repository cannot be confirmed to match the attestation, there is no demotion. A demoted file is still
collected and analyzed as usual. This score and its reason are used only for queue ordering and are not passed to the
final verdict or the model input.

An attestation only shows which CI published the release. It is not evidence that the CI was not hijacked. A hijacked
workflow carries a valid OIDC attestation. The demotion therefore only delays queue order by about ten hours, and no demotion
is applied if the release metadata shows a change that looks like a hijack (`publisher_changed`, `maintainer_changed`,
`install_hook_added`, `install_command_changed`, `external_dependency_added`). If the snapshot is missing or its values
are invalid, a warning is logged and only the demotion is turned off. The collector does not stop. Verification
libraries such as sigstore are loaded on the first verification, so a deployment that does not enable the feature never
loads those dependencies.

A waiting job earns 1 point of sort score every 30 minutes in the `packages/pipeline` queue. The stored original
priority is not changed, and the bonus is applied only to the claim order.

## Download boundary (`fetch.py`, `transport.py`)

The default `CollectorMode` is `metadata-only`. `fetch_artifact` works only when the environment variable
`HYENA_COLLECTOR_MODE=artifact-fetch` and the exact confirmation string `HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED`
are both present. The collect worker re-reads this policy for every job, so removing `HYENA_COLLECTOR_MODE` stops
collection from the next job.

- Origin host allowlist: `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`. HTTPS only, up to 3 redirects, and
  each redirect is validated again.
- Private, link-local and metadata addresses are blocked. `PinnedHttpsTransport` pins the connection to one DNS address
  verified as a public IP, validates the certificate against the original hostname, and does not inherit the proxy
  environment.
- The size limit is 100 MiB. Exceeding it raises `ArtifactTooLarge` (a subclass of `CollectorSafetyError`), and the
  collect worker records this as `OVERSIZE` and every other rejection as `FETCH_FAILED`.
- The collector does not decompress or execute packages.

## CLI

`hyena-collector normalize-manifest --input ... --output ...` normalizes a manifest JSON without any network access.
`hyena-collector status` is an old command that prints a fixed string summarizing the state before an external collector
was adopted, so it does not show operational state. Operational collection runs through the `poll` and `collect` roles
of `hyena-worker`.

For detailed operating procedures, follow the [Artifact Runbook](../../docs/security/malware-artifact-runbook.md).
