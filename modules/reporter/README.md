# Hyena Reporter

The Reporter bundles the SAST/DAST signals, the local LLM's raw verdict, and the final verdict after the verification rules
into a single `AnalysisReport` contract. The raw verdict and the final verdict are kept in different fields,
and if DAST did not run or failed, the report states this explicitly as a limitation and an error.

It does not run the input package's code and does not access the network. The CLI only reads and writes
JSON contracts that have already been generated.

When a verdict changes, `adjudication_records` keeps the rule ID and version, the labels before and after, the reason, and the evidence
signal IDs. The report also records the input variant, the prompt and policy versions, the per-stage processing times, and the total
processing time.

`human_review_status` is `not_required` only when the final verdict is `benign` and DAST is `succeeded` or `skipped`,
and `pending` in every other case. Human review results are not written into the report file. They are recorded
separately in the DB (the dashboard admin feature).

In the pipeline, `apps/orchestrator` calls `build_report`. The standalone CLI has three commands.

- `hyena-reporter build --input ... --raw-verdict ... --final-verdict ... [--timings ...] --output ...`
- `hyena-reporter openssf-draft`: the OpenSSF draft below
- `hyena-reporter openssf-validate`: local validation of the draft

## Submission drafts (`submission.py`)

From a report that a person has confirmed as malicious, it builds draft text to paste into the registry reporting forms (npm, PyPI) and an
OpenSSF draft. It fills a fixed template from the stored `AnalysisReport` and a short summary written by the reviewer.
It uses no language model and does not include the model's rationale. The package, version, archive hash, and reporter lines are
locked, and the body the reviewer edited is checked again for private material that got mixed in (it rewrites nothing and only
reports the problem). The dashboard admin screen builds drafts with this module and stores them in the DB. This module does not
connect to or submit to any registry.

## OpenSSF individual PR draft (stage 1)

The Reporter can convert a final `AnalysisReport` into a draft of an OpenSSF malicious-packages
individual PR that a person can review. This feature creates only three files, locally under `data/`.

```text
data/disclosure/<case>/
├─ review.md                 # private review sheet and approval checklist
├─ draft-manifest.json       # SHA-256 of the exact bytes and done/not-done status
└─ osv/malicious/
   └─ <npm|pypi>/<package>/MAL-0000-*.json
```

The OpenSSF JSON follows the current individual contribution format: it omits `id` and `summary`, and records exactly one
version of one package. The internal `pypi` is converted to the OSV ecosystem name `PyPI`, and the PyPI name and path are normalized
the PEP 503 way. An npm scope is preserved as an `npm/@scope/name/` directory.

The conditions for generating a draft are deliberately strict:

- The final verdict must be `malicious`, or **human review must be complete with `confirmed_malicious`**.
- The artifact must be `AVAILABLE` and have an integrity-verified SHA-256 and an exact version.
- The final verdict must cite real signal IDs, and at least one of them must have evidence that can be investigated.
- Local paths, artifact URIs, typical token or secret values, and OpenSSF reserved phrases are removed or rejected.
- Registry URLs are not added automatically. The archive itself is not put in the IOC file list.
- IOCs that the analyzer put in the payload have not had their format and meaning verified separately, so they are not published automatically.
- If `--existing-osv-root` is given, existing reports for the same package are checked and creating a new report is blocked.

### Building a draft

```powershell
uv run hyena-reporter openssf-draft `
  --report data/results/<analysis-report>.json `
  --output-directory data/disclosure/<case> `
  --credit-name "Hyena Research Team" `
  --credit-contact "https://github.com/smiling-hyena" `
  --reference "REPORT=https://example.org/public-analysis" `
  --existing-osv-root C:\path\to\malicious-packages
```

`--credit-contact` and `--reference TYPE=URL` can be repeated. Pass only values that are fine to publish.

**References go in only when a person supplies them.** The registry URL (`npmjs.com/package/...`) is not attached,
because the link dies once a malicious package is taken down. If there
are no references at all, the `references` key itself is not written, and the upstream validator accepts that shape too.
The draft path must be under the current repository's `data/`, which is excluded from Git. Running again with the same input
allows the same bytes, but does not overwrite a file that a person edited.

### Cases the pipeline could not confirm

Some cases stopped at `suspicious` in the pipeline, but a person read them and confirmed them as malicious. That is a limit of the rules, not
an observation that the package is clean, so it does not block publication. A draft is built only if **the public document
states who confirmed it and when**.

```powershell
uv run hyena-reporter openssf-draft `
  --report data/results/<analysis-report>.json `
  --output-directory data/disclosure/<case> `
  --credit-name "smiling-hyena" `
  --confirmed-by-review "smiling-hyena" --review-date <YYYY-MM-DD>
```

The first line of `details` becomes: "Basis: automated analysis scored this package `suspicious` and did not
confirm it; … confirmed the package malicious on <date>."
`draft-manifest.json` keeps `verdict_basis: human_review` along with the reviewer, the date, and the pipeline label.
The two flags must be used together, and the draft is rejected unless the report's human review is `confirmed_malicious`.
The dashboard submission draft (`openssf_document_from_body`) also takes the review confirmation date and inserts the same sentence.

### IOC

`database_specific.iocs` has the same **object** shape as upstream
(`domains`, `ips`, `urls`, `files`; a file entry has `paths`, `note`, `source`, `digests`,
and `source` is one of `PACKAGE_ARCHIVE`, `DROPPED`, `IN_MEMORY`). If you pass a string array, that repository's
`validate` CI fails. Our validator rejects it first, for the same reason.

Only values **a person specified** go in. IOC candidates that the analyzer put in the payload are still not
published automatically.

```powershell
uv run hyena-reporter openssf-draft `
  ... `
  --ioc-domain callback.example.org `
  --ioc-url https://callback.example.org/collect `
  --ioc-file '{"paths":["package/payload.js"],"digests":{"sha256":"..."},"source":"PACKAGE_ARCHIVE","note":"..."}' `
  --archive-ioc
```

The validator rejects the sandbox's own addresses (loopback, private ranges, `.local` and the like), local paths, and malformed
hashes. `review.md` includes the list of IOCs to be published and a "check that none belong to the sandbox" checklist item.

**Put only files the package contains or drops into `iocs.files`.** Do not add
the package itself (`.tgz`, `.whl`). OpenSSF reviewers ask for this. The archive's SHA-256 is already in the `details`
sentence.

### Local validation and human approval

```powershell
$draft = Get-ChildItem `
  -Path data/disclosure/<case>/osv/malicious/npm/<package>/MAL-0000-*.json |
  Select-Object -First 1

uv run hyena-reporter openssf-validate `
  --input $draft.FullName
```

This check covers the conservative OSV subset this module supports, sensitive information, field count, the exact version,
the `MAL-0000-*` file name, and the canonical path. Before the final submission, copy the JSON to the same relative path in the current
`ossf/malicious-packages` fork, and make it pass that repository's latest validator and CI as well. Then a person confirms every item of the `review.md` checklist
and creates the individual PR by hand.

This stage 1 CLI has no GitHub login, fork or branch creation, commit or push, or PR creation. (The dashboard's draft
storage goes through the `submission.py` path above, and it also makes no external submission.)
`draft-manifest.json` also states `external_submission: not_performed` and
`upstream_validation: not_run` to tell a local draft apart from an actual report.
