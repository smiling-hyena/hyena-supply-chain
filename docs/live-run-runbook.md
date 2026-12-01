# Full pipeline run procedure, including the collector

This document describes the procedure for running every stage once, **downloading real packages from the registry**: Collector → Preparer → SAST → (optional)
DAST → LLM → verification rules → Reporter → Dashboard, using `scripts/collect_and_analyze.py`. Evaluation cycles start from samples that have already been downloaded; this run exercises the collection stage for real.

> **This is not the procedure for continuous operation.** Continuous operation runs containers on the analysis VM
> that split into roles (`poll` → `collect` → `analyze`, and so on) and run through the DB job queue. For the structure, see
> [architecture](architecture.md). The two collection keys
> (section 2) are needed just the same by the `poll` and `collect` roles of continuous operation (without them the pod refuses to start). This document is kept for
> one-off trial runs done by hand.

**Running this requires explicit approval, because it contacts the registries.** This document only describes preparation and commands.

## 1. How this run differs from other runs

| | Evaluation cycles | This run |
|---|---|---|
| Starting point | Extracts that already exist in `data/` | **HTTPS collection from the registry** |
| Collection path | None (or the plain `urlopen` in `scripts/benign_control_set.py`) | `hyena_collector.fetch_artifact` + `PinnedHttpsTransport` |
| Samples | Fixed manifest | **Whatever the registry change feed gives** (`scripts/discover_targets.py`) |
| Output | `results/` (for aggregation tools) | `reports/` (the format the dashboard reads as is) |

## 2. Safeguards

Collection starts **only when both keys are present**. With only one, or with a typo, it stops with exit code 2.

```
HYENA_COLLECTOR_MODE=artifact-fetch
HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED
```

Other safeguards:

- Host allowlist: it connects only to `registry.npmjs.org`, `pypi.org`, and `files.pythonhosted.org`.
- DNS pinning: it connects only to the resolved address, and rejects loopback, private, and documentation ranges (tests check that
  `203.0.113.7` is rejected).
- The size limit applies **before any body bytes move**. Where it triggers differs by ecosystem, though.
  - PyPI publishes the transfer size and SHA-256 for every release. Oversized files are filtered out at the metadata stage, and after download
    the hash is checked as well.
  - npm **does not publish the compressed size.** `dist.unpackedSize` is the size after unpacking, so it
    differs from the transfer size, and `dist.shasum` is SHA-1, not the SHA-256 the store verifies. So
    npm downloads without a prior declaration, and the limit triggers on the `Content-Length` response header, at a point where
    not one byte of the body has been read yet. If the header is missing or lies, the streaming limit
    catches it and the partial file is deleted.
  - As a result, for npm `--max-total-bytes` cannot be computed before downloading. The total budget
    can be exceeded by up to one artifact, and the run stops at the point it is exceeded.
- Media type allowlist, a cap of 3 redirects, and connect, read, and overall timeouts.
- The output root must be under `data/` (the area excluded from Git). If you point outside it, the run does not start.
- Downloaded bytes are stored as they are in the `ArtifactStore`. **The runner does not unpack, install, import, build, or
  run anything.** Execution happens only inside the approved DAST sandbox, and only when
  `--dast-runtime-root` is given.

## 2-1. Artifact size variance

Collected artifact sizes are very uneven. A few of the largest artifacts can account for most of all bytes, and the
per-artifact limit alone cannot handle this, because all of them can still be under the limit.

Three controls therefore apply together.

| What it prevents | How |
|---|---|
| A package that is small compressed but huge when unpacked | `--max-unpacked-bytes`. It filters on the value npm declares, **before downloading**. The only cost is one metadata read, and no transfer happens |
| Large packages at the front using up the budget for the ones behind | `--artifact-share-factor`. The cap is a multiple of the share you get by dividing the remaining budget by the number of remaining targets. As the budget shrinks, the cap tightens with it |
| Samples tilting toward small packages when the budget is tight | `--artifact-share-floor-bytes`. A lower bound on the share cap |

The reasons recorded in the ledger differ from one another, and the difference matters:

- `skipped:artifact-too-large`: over the per-artifact limit
- `skipped:unpacks-too-large`: over the unpacked size limit
- `skipped:over-share`: larger than its share of the remaining budget. **The run continues**
- `skipped:budget`: does not fit in the remaining budget. If the remaining budget is less than the share floor, the run ends here

One large package does not end the whole run. It ends only when the budget is actually exhausted.

## 3. Preflight checks

```powershell
# Model server. Locally it is loopback; remotely it needs an HTTPS endpoint and an API key
curl -s $env:HYENA_LLM_BASE_URL/health

# DAST VM (needed only when you turn DAST on). No containers should be running.
# Whether the transport is multipass or ssh is decided by HYENA_DAST_TRANSPORT (multipass if unset).
# A local VM uses multipass; a cloud DAST VM uses ssh (through an IAP tunnel)
multipass exec <dast-vm-name> -- bash -c 'docker ps -q | wc -l'   # multipass
ssh -i <key> <user@host> 'docker ps -q | wc -l'                    # ssh

# Code state
uv run pytest -q
```

For a measurement cycle, use `scripts/run_cycle.py` instead of this section. The runner checks the environment variables, preflight check,
safety profile, and smoke test in order, and refuses to start if any one of them cannot be confirmed.

## 4. Target list: fetched from the registry

A person does not pick the targets. `scripts/discover_targets.py` reads each registry's public change
feed and builds the list in the order the packages were just published.

```powershell
uv run python scripts/discover_targets.py `
  --out data/live-run-1/targets.json `
  --npm 10 --pypi 10
```

Where it reads from:

| Ecosystem | Feed | Resumable |
|---|---|---|
| npm | `replicate.npmjs.com/_changes` (CouchDB change stream, has `seq`) | Yes: `checkpoint_position` reads `last_seq` |
| PyPI | `pypi.org/rss/updates.xml` (new versions of existing packages) + `pypi.org/rss/packages.xml` (new registrations) | **No**: the serial change log is not open to anonymous clients |

This stage **reads metadata only.** It does not request artifacts, so it runs even without the two collection keys,
and conversely this stage alone moves no bytes. The discovery host list
is separate from the fetch allowlist and does not widen it.

What it filters out: deletion events, `_design/` documents, names that do not fit the ecosystem's naming rules, and duplicates within the same window. How many were dropped and why
is recorded in `data/live-run-1/discovery-ledger.json`. In the same file,
each discovery is recorded in the shape of the `RegistryEvent` contract.

The resulting `targets.json` is a list of `{"ecosystem", "name"}`. The version is left blank, and the runner fetches the registry's
current latest version. If you want to write the list yourself, use the same format, and you can add `"version"` too.
Either way the file must be under `data/` (the collection targets are themselves operational information).

**Remember that these are freshly published packages.** The top of the change feed is mostly new, small packages, so
SAST has little to look at and the share of insufficient-evidence verdicts can come out high. The purpose of this run is
to check the plumbing, not to measure the detection rate (see section 9).

## 5. Running

```powershell
$env:HYENA_LLM_BASE_URL = 'http://127.0.0.1:8080'
$env:HYENA_LLM_API_KEY  = (Get-Content 'data\llm\runtime\llama-api-key.txt' -Raw).Trim()
$env:HYENA_DAST_VM_NAME = '<dast-vm-name>'

# The two collection keys: turn them on for this run only
$env:HYENA_COLLECTOR_MODE = 'artifact-fetch'
$env:HYENA_COLLECTOR_FETCH_CONFIRM = 'FETCH_APPROVED'

uv run python scripts/collect_and_analyze.py `
  --targets data/live-run-1/targets.json `
  --root data/live-run-1 `
  --max-packages 20 `
  --max-total-bytes 200000000 `
  --max-artifact-bytes 25000000 `
  --delay-seconds 1.0 `
  --dast-runtime-root modules/dast/runtime `
  --dast-max-runs 20 `
  *> data/live-run-1/logs/run-stdout.log
```

**To go in stages**, first collect only with `--collect-only`, check the result (`logs/collection-ledger.json`),
then run the same command again without that option.

**To look at the results without DAST first**, drop `--dast-runtime-root` and `--dast-max-runs`. Then
every package goes only as far as static analysis, and DAST is honestly recorded as `SKIPPED`.

When the run ends, `data/live-run-1/logs/collection-ledger.json` holds the per-package
collection success, failure, and skip reasons, and the reason the run stopped.

## 6. Dashboard

```powershell
$env:HYENA_REPORTS_DIR = 'data/live-run-1/reports'
uv run hyena-dashboard-api   # or: uv run uvicorn hyena_dashboard_api.app:create_app --factory
```

Open `http://127.0.0.1:8000/` in a browser.

**`HYENA_REPORTS_DIR` must point at this run's directory.** The viewer reads that entire directory
as the list.

`/api/reports` returns only one page: 50 items by default, paged with `limit` and `offset`, and
`limit` is capped at 200. The dashboard screen draws the list and the
totals from `/api/reports/summary` (one line per report), and receives a single report from `/api/reports/{report_id}` only when you open its details.

## 7. Recommended limits

Collection makes 2 HTTPS requests per package (metadata + artifact),
and `--delay-seconds` spaces them out.

| Option | Recommended value (first run) | Reason |
|---|---|---|
| `--max-packages` | **20** | Even if something goes wrong, what you lose at once is small, and a person can read all of the logs at this scale |
| `--max-artifact-bytes` | **25000000** (25MB) | The lower the limit, the less chance that one large artifact monopolizes time and disk |
| `--max-total-bytes` | **200000000** (200MB) | Set below the worst case of 20 × 25MB, so the total stops first even if every per-artifact limit is filled |
| `--max-unpacked-bytes` | **100000000** (100MB) | The unpacked size npm reports. The compressed limit cannot bound this: compression ratios vary widely, so a 25MB tarball could unpack to several times that. `0` turns it off |
| `--artifact-share-factor` | **8** | How many times the per-target share of the remaining budget (remaining budget divided by remaining targets) one artifact may use. It keeps the large packages at the front from using up the share of those behind. `0` turns it off |
| `--artifact-share-floor-bytes` | **8388608** (8MiB) | The share cap never goes below this. The cap must not cut ordinary packages just because the budget is tight, tilting the sample toward small ones |
| `--delay-seconds` | **1.0** | With 2 requests per package, that is at most about 1 request per second. Both npm and PyPI ask for "reasonable use" of their public APIs, and this rate is within that |
| `--dast-max-runs` | **20** (= `--max-packages`) | A hard cap on the number of sandbox runs. Packages beyond this number get static analysis only |
| `--llm-workers` | **2** | The local model server runs with `--parallel 1`, so the gain comes not from concurrent calls but from hiding LLM time behind DAST |

**For the first run, going even smaller is recommended**: run once with `--max-packages 5` and `--dast-max-runs 5`,
check the collection ledger, reports, and dashboard by eye, and then raise it to 20.

The order for scaling up: 20 → 50 → 100. Anything larger should be decided only after checking dashboard response size and
sandbox time.

## 8. What to check with this run

- Do success and failure reasons appear in the collection ledger (in particular, do the size and type rejections trigger as intended)?
- Does the SHA-256 of each collected artifact appear in the manifest as the value the store computed?
- Does the SAST tier distribution match what is expected for benign packages?
- How many packages does DAST pick in candidate selection, and how many does it skip?
- Does the dashboard draw the list, the details, and all the SAST/DAST/LLM tabs?

## 9. Known limitations

- Discovery in this script is **read once and done.** It fetches the top N items of the feed but does not
  save the position and keep following. Following continuously is the job of the `poll` role in continuous operation.
  For npm, the `seq` checkpoint is kept in the DB (`collector_checkpoints`) and resumed, and for PyPI there is no
  position to resume from, so it rereads the RSS feed every time.
- The PyPI RSS feed holds only recent items and has no position to resume from. If more is published between feed reads than
  the feed holds, some packages can be missed.
- npm metadata's `dist.shasum` is SHA-1, so it is not used as a pre-declared digest. The store
  computes and records SHA-256 itself. PyPI provides SHA-256, so it is checked as is.
- Verdict performance is not evaluated by this run. A few dozen live packages without ground-truth labels are not a sample from which you can state
  recall or false-positive rates. See the [evaluation methodology](evaluation/README.md) for how those are measured.
