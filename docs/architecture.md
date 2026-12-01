# Architecture

This document describes the overall structure based on what the code does today. A summary and diagram are in the root
[README](../README.md). How the system is evaluated is described in the [evaluation methodology](evaluation/README.md).

## Principles

Module boundaries are drawn by file/JSON contracts (`packages/contracts`) and a PostgreSQL job queue (`packages/pipeline`).
The analysis logic can run one-shot without a DB (`hyena-analyze run`), and the production worker handles DB claims and
result storage.

```text
registry feed
    ↓ poll → FETCH job
ArtifactManifest (stored in quarantine)
    ↓ collect → PREPARE job
PreparedArtifact
    ↓ SAST
SignalBundle(SAST)
    ↓ DAST
SignalBundle(DAST)
    ↓ LLM
raw Verdict
    ↓ VERIFIED ADJUDICATION
final Verdict
    ↓ REPORTER
AnalysisReport(JSON) → Dashboard · notifications → human review (report_reviews)
```

A SAST failure produces no LLM input (`LlmInput` requires a successful SAST bundle). When DAST is disabled or no candidate
is selected, this is not hidden as a failure; it is passed along as `StageOutcome.SKIPPED`. The LLM and Reporter still run,
but the report records the limitation that "no dynamic behavior was observed".

DAST failures and unsupported cases are also passed to the LLM input as they are, not dropped. If an infrastructure or platform
limit turned into a silent omission, the evidence for the verdict would be distorted (`LlmInput.require_matching_terminal_inputs`).
When the observation is valid but the planned stages did not all finish (a lifecycle script ended with a non-zero code,
a probe was cut off midway, or packets were only partly interpreted), the outcome is recorded as `StageOutcome.PARTIAL`.
It is a value separated from both `SUCCEEDED` and `FAILED`, so that evidence already collected is not discarded while the
fact that the run is incomplete stays visible. As a stage state it leads to `DAST_COMPLETE`.

The model's raw verdict from the LLM and the final verdict after the deterministic verified rules are kept as separate
`Verdict` objects. The Reporter overwrites neither. It puts evidence IDs, per-stage processing times, errors, and the
human-review status into the `AnalysisReport`.

## Deployment planes

The reference setup consists of three planes and the services around them. The analysis plane is a single container (`hyena-pod`) on a cloud VM,
and PostgreSQL and several roles (daemons) run together inside it. The only place where packages are actually
executed is the separate DAST VM, and the verdict model is served over HTTPS by vLLM on a GPU host.

```mermaid
flowchart LR
    REG["npm replicate _changes<br/>PyPI RSS"]

    subgraph AVM["Analysis VM (cloud)"]
        subgraph POD["Container hyena-pod"]
            PG[("PostgreSQL<br/>Unix socket only")]
            ROLES["Roles: poll · collect · analyze×N · reap<br/>export · backup · notify · prune · ingest · restore"]
            GUARD["sandbox-guard"]
            RELAY["pypi-relay"]
            API["dashboard-api :8000"]
        end
        DISK[("LUKS data disk<br/>quarantine · reports · DB")]
    end

    subgraph DVM["DAST VM (cloud, managed group of size 1)"]
        SBX["Docker + gVisor runsc<br/>Per-run sinkhole network"]
    end

    GPU["GPU host<br/>vLLM"]
    RUN["Public relay<br/>(Caddy)"]
    GCS[("Object storage<br/>Encrypted export · DB backup")]
    CHAT["Chat channels<br/>Verdict · ops"]
    USER["Visitors · administrators"]

    REG -->|"poll · collect"| ROLES
    ROLES --- PG
    ROLES --- DISK
    ROLES -->|"ssh (IAP tunnel or internal IP)<br/>Runtime sync · attestation · execution"| SBX
    GUARD -->|"ssh: boot_id check"| SBX
    SBX -->|"Allowlisted dependencies only"| RELAY
    ROLES -->|"HTTPS + API key"| GPU
    ROLES -->|"export · backup"| GCS
    GCS -->|"restore"| ROLES
    ROLES -->|"notify · alerts"| CHAT
    USER -->|HTTPS| RUN -->|"Internal IP :8000"| API
```

| Plane | Reference setup | What it does |
|---|---|---|
| Analysis plane | Cloud VM, one `hyena-pod` container (`--restart unless-stopped`), LUKS data disk mounted at `/workspace` | Collection, queue, archive extraction, SAST, DAST orchestration, LLM calls, reports, dashboard, export, backup, notification, retention |
| DAST plane | Cloud VM (a managed instance group of size 1 works). Docker + gVisor `runsc`, per-run sinkhole network | Actual installation, execution, and observation of collected packages. The only place packages are executed |
| Verdict model | vLLM on a GPU host, HTTPS | LLM raw verdict |
| Public dashboard path | A relay in front of `dashboard-api` on the analysis VM's internal IP | Public HTTPS |
| External storage | Object storage bucket (create-only, write-only permission) | Encrypted report bundles and DB backups |
| Notification | Verdict channel and operations channel | Immediate malicious alerts, suspicious summaries, operational alarms |

The `hyena-pod` entry point can also run the analysis plane on a hosted CPU pod (IAP tunnel).

The local development environment is different. `infra/compose.yaml` starts only PostgreSQL (`127.0.0.1:5432`) and the tool profiles (migration,
toolbox), and DAST uses a local multipass VM.

## Analysis plane: `hyena-pod`

`hyena-pod` (`apps/worker/src/hyena_worker/pod.py`) is the entry point that starts the DB and all roles inside a single
container. It starts as root to prepare the machine, and every process that handles packages runs as the `hyena` user.

### Roles

Roles are chosen with `HYENA_POD_ROLES`. The default is `analyze reap dashboard`.

| Role | Form | What it does |
|---|---|---|
| `poll` | Resident | Reads the registry feed and enqueues `FETCH` jobs |
| `collect` | Resident | Claims `FETCH`, downloads the artifact, stores it in quarantine, then enqueues a `PREPARE` job |
| `analyze` | Resident, `HYENA_POD_ANALYZE_WORKERS` instances (max 8) | Claims `PREPARE`, runs the whole analysis, and writes the report |
| `reap` | Periodic | Returns jobs whose lease has expired to the queue |
| `export` | Periodic | Encrypts reports and uploads them to object storage (append-only, never deletes) |
| `backup` | Periodic | Encrypts DB dumps and uploads them to object storage |
| `restore` | Periodic | Downloads the report bundles from the bucket and restores them into the report directory (report JSON only) |
| `ingest` | Periodic | Receives encrypted sample bundles made by the operator over the ssh path, puts them into quarantine, and enqueues `PREPARE` |
| `notify` | Periodic | Reads the report tree and sends verdict notifications to the verdict channel. Malicious ones immediately (risk 0-100 on the first line), suspicious ones in batches |
| `prune` | Periodic | Cleans up analysis inputs, sandbox evidence, and quarantine originals according to retention periods, and pauses or resumes analysis based on disk usage. It does not delete reports; it only compresses them. If the median publish-to-collect delay of reports from the last 3 hours exceeds 24 hours for an ecosystem (when there are 20 or more reports), it alerts the operations channel (once every 6 hours) |
| `dashboard` | Resident | `hyena-dashboard-api` (FastAPI) |

Two more daemons run in addition to the roles.

- `sandbox-guard`: every 60 seconds it reads the DAST VM's `boot_id` and compares it with the value recorded at startup. If they differ
  (the VM was recreated by preemption or rebooted), it exits with code 75, which triggers a container restart.
  It starts only in an `analyze` configuration where automatic attestation, the cloud path, and DAST are all enabled.
- `pypi-relay`: starts in an `analyze` configuration where DAST is enabled (port 8765). It forwards the dependencies that pip in the PyPI sandbox uses,
  after filtering them with an allow list computed from registry metadata before execution, plus sha256. The only new path out of
  the DAST VM host is this relay's one port.

There are two CLI-only commands: `recover` (takes back jobs held by the previous start on restart) and `selftest` (a check that passes one
synthetic package through the queue).

`poll` and `collect` start only when, besides the role name, both collection keys are present
(`HYENA_COLLECTOR_MODE=artifact-fetch`, `HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED`). The collector's default mode is
`metadata-only`.

### Startup order

1. Prepare volume directories (quarantine, prepared, reports, preflight, dast-work under `/workspace/data`)
2. Move secrets from environment variables into files under `/run/hyena` and remove the values from the daemon environment
3. Start PostgreSQL inside the container (when no separate `DATABASE_URL` is given). It uses only a Unix socket and peer
   authentication, with no TCP listener
4. `alembic upgrade head`, then `hyena-worker recover`
5. If `HYENA_GCP_PROJECT` is set, write the ssh path to the DAST VM
6. In an `analyze` configuration with DAST enabled
   1. (On the cloud path) sync the DAST runtime in the image to the VM (`scripts/sync_runtime_to_vm.py --apply`).
      If it fails, startup stops
   2. Refresh the gVisor trace slot sessions (failure is only a warning)
   3. Clean up npm and PyPI orphan containers and sinkhole rules (best effort)
   4. Automatic attestation (`HYENA_POD_ATTESTATION_MODE=auto`, `scripts/attest_dast_vm.py`). If it fails, startup stops
   5. Record the VM `boot_id` (the value `sandbox-guard` will compare against)
   6. npm and PyPI preflight checks (one harmless fixture each). If they fail, startup stops
7. Start the supervisor and the role daemons

If `analyze` is enabled without DAST settings, it runs as a static-analysis-only worker and leaves a warning that verdicts have no execution observations.

### Supervisor and exit code 75

When a resident role ends, the supervisor restarts it with an increasing delay, and it runs periodic roles once at fixed intervals.
If the same role fails repeatedly, it alerts the operations channel (once an hour).

When an `analyze` worker or `sandbox-guard` ends with **exit code 75**, the supervisor does not restart only that daemon; it
ends the whole container with 75. Restarting only the worker would keep trusting the attestation and preflight check of a VM that
may already be gone. When the container restarts, the startup order above redoes the sync, attestation, and preflight check against the new VM.
A worker ends with 75 in these cases:

- The DAST stage fails 5 times in a row (default): this is taken to mean the sandbox is gone, not that the package is the problem
- The approved DAST run budget is used up (`HYENA_POD_DAST_MAX_RUNS` divided by the number of workers): the queue is not
  kept draining without DAST. Renewing the budget is a human decision

When PostgreSQL ends, the container ends too. On a termination signal, daemons stop first and PostgreSQL stops last.

## Analysis path


```mermaid
flowchart LR
    REG["npm replicate _changes<br/>PyPI RSS"]
    COL["Collector / Fetcher<br/>Collect · verify hash · quarantine"]
    PRE["Preparer<br/>Safe unpacking · inventory"]
    SAST["SAST<br/>Collect static signals"]
    DAST["DAST Sandbox<br/>Collect dynamic signals"]
    NORM["Shared Contracts<br/>LlmInput"]
    LLM["LLM<br/>Raw verdict"]
    RULE["Verified Adjudication<br/>Apply verification rules"]
    REP["Reporter<br/>Produce AnalysisReport"]
    WEB["Dashboard"]
    HUMAN["Human review<br/>(report_reviews)"]

    REG -->|"FETCH job"| COL -->|"PREPARE job"| PRE --> SAST --> DAST --> NORM --> LLM --> RULE --> REP
    REP --> WEB
    WEB --> HUMAN

    DAST -. "Disabled · no candidate selected: SKIPPED<br/>Attestation · safety conditions not met: BLOCKED" .-> NORM
```

The flow above is the whole path of one package. The sections below describe each step.

An `analyze` worker claims only `PREPARE` jobs and, within one job, runs the whole analysis through the orchestrator library
(`hyena_orchestrator.start_analysis`, `finish_analysis`).

1. **Preparer**: receives verified bytes from quarantine, inspects the archive, and extracts it to build a listing. It does not
   execute the package. If the archive is rejected (oversize member, duplicate or dangerous path, etc.), the worker writes a "refused"
   report with `insufficient_evidence` and the rejection reason, without a verdict, and ends the job as a permanent failure.
2. **SAST**: collects static signals.
3. **DAST** (`hyena_dast.analyze`): checks in this order.
   - If the runtime settings or attestation cannot be read: `BLOCKED` (`runtime_attestation_invalid`)
   - If execution is not enabled: `SKIPPED`
   - If the package drops out at candidate selection `dast-eligibility-v4`: `SKIPPED`
   - If any safety profile (`DastSafetyProfile`) item is insufficient or the executor differs from the attestation: `BLOCKED`
   - Only when all of these pass does the executor run on the VM. An executor exception is `FAILED`
4. **LLM raw verdict** (`decide_raw`), **verification rule application** (`apply_verified_adjudication_with_records`),
   **Reporter** (`build_report`).
5. Write the report as `reports/<report_id>.json`.

Steps 1-3 (the half tied to the sandbox) and step 4 (the half tied to the model) share no state, so the worker hands one package's LLM
call to a thread and immediately starts the next package's DAST.

Evaluation cycles run the same modules assembled directly by `scripts/run_cycle.py`, and a single run
is `hyena-analyze run`.

### Data flow by stage

```text
RegistryEvent
  └─ Collector/Fetcher
       └─ ArtifactManifest
            └─ Preparer
                 └─ PreparedArtifact
                      └─ SAST
                           └─ SignalBundle(SAST)
                                └─ DAST
                                     └─ SignalBundle(DAST: SUCCEEDED | PARTIAL |
                                        FAILED | SKIPPED | BLOCKED | UNSUPPORTED)
                                          └─ LlmInput
                                               ├─ raw_llm_verdict
                                               └─ final_verdict
                                                    └─ AnalysisReport
                                                         ├─ Dashboard
                                                         └─ Human review
```

| Stage | Input | Output | Core responsibility |
|---|---|---|---|
| Collector | npm/PyPI registry event | `ArtifactManifest` | Download the artifact (100 MiB per-file limit), verify the registry hash and SHA-256, store in quarantine, record collection state |
| Preparer | `ArtifactManifest` | `PreparedArtifact` | Verify the archive, unpack it, and build a file inventory without running the package. A refused archive is left by the worker as a "refused" report |
| SAST | `PreparedArtifact` | `SignalBundle` | Collect lifecycle/install hooks, triggers, sources, sinks, evidence, and paths |
| DAST | `DastInput` | `SignalBundle` | Check attestation -> select candidates (`dast-eligibility-v4`) -> check the safety profile -> observe process, filesystem, env, and DNS/network behavior in an isolated sandbox |
| LLM | `LlmInput` | raw `Verdict` | Integrated verdict using only the normalized evidence from SAST/DAST |
| Adjudication | raw `Verdict` + Signal | final `Verdict` | Conservative adjustment with verified semantic rules |
| Reporter | Two Verdicts and Signals | `AnalysisReport` | Preserve the raw verdict, final verdict, evidence, errors, processing time, limitations, and human review status |
| Dashboard | `AnalysisReport` | Screens and review records | Display by reading only the report JSON; administrator reviews and submission drafts are recorded in the DB |

### Collection feeds

- npm: `replicate.npmjs.com/_changes`. It resumes by sequence number (seq) and keeps the position in the DB `collector_checkpoints`.
  The position moves only **after** all 600 lines read at a time have been queued or skipped, with the reason recorded.
  Because more lines are read than the processing limit allows, a selection step reads each line's abbreviated npm document, first picks
  dependency-confusion shapes, first releases, and packages with few versions, and keeps five of the limit's slots for existing packages.
  Skipped names are recorded with the reason in one file per day. Details are in the [module README](../modules/collector/README.md).
- PyPI: RSS `rss/updates.xml` and `rss/packages.xml`. PyPI's serial change log is not open to anonymous clients,
  so it is not used, and the RSS has no position to resume from.
- Downloads are capped at 100 MiB per file. Files over the cap are not discarded; they leave an `oversize` status and registry metadata.

## Job queue and stage states

The only thing stored in the DB is the **job queue state** (`jobs.status`).

| State | Meaning |
|---|---|
| `pending` | Newly enqueued job |
| `running` | A worker holds the lease and is processing it |
| `succeeded` | Finished |
| `retry_wait` | Waiting again after a failure, an expired lease (`reap`), or an interruption by restart (`recover`). Becomes claimable again once `available_at` has passed |
| `dead_letter` | Attempts used up or permanent failure |

Job queue (the `jobs` table in `packages/pipeline`):

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> running: claim
    retry_wait --> running: claim (wait time elapsed)
    running --> succeeded
    running --> retry_wait: failure · lease expiry (reap) · restart recovery (recover)
    running --> dead_letter: permanent failure · attempts exhausted
```

`JobType` also defines `SAST`, `DAST`, `LLM`, `REPORT`, and `HUMAN_REVIEW` besides `FETCH` and `PREPARE`, but
the jobs the production path enqueues are only `FETCH` and `PREPARE`.

The analysis stage state (`PipelineStage`) is not stored. While the orchestrator runs one analysis, it is used in memory to check with
`require_transition` that no stage was skipped. The allowed transitions are in
`packages/pipeline/src/hyena_pipeline/stages.py`.

Analysis stages (in memory, not stored):

```mermaid
stateDiagram-v2
    [*] --> COLLECTED
    COLLECTED --> SAST_PENDING
    SAST_PENDING --> SAST_COMPLETE
    SAST_COMPLETE --> DAST_PENDING
    DAST_PENDING --> DAST_COMPLETE: success · partial observation · failure · unsupported
    DAST_PENDING --> DAST_SKIPPED: disabled · no candidate selected
    DAST_PENDING --> DAST_BLOCKED: attestation · safety conditions not met
    DAST_COMPLETE --> LLM_PENDING
    DAST_SKIPPED --> LLM_PENDING
    DAST_BLOCKED --> LLM_PENDING
    LLM_PENDING --> LLM_COMPLETE
    LLM_COMPLETE --> REPORTED
    REPORTED --> [*]
```

- From `DAST_PENDING`, a `SKIPPED` result goes to `DAST_SKIPPED`, `BLOCKED` goes to `DAST_BLOCKED`, and anything else (`SUCCEEDED`,
  `PARTIAL`, `FAILED`, `UNSUPPORTED`) goes to `DAST_COMPLETE`. All three lead to `LLM_PENDING`.
- The real path ends at `REPORTED`. No code moves on to `HUMAN_REVIEW_PENDING` or `COMPLETE` in the transition table.

Human review appears in two places. A report's `human_review_status` is `NOT_REQUIRED` when the final verdict is benign and DAST succeeded
or was skipped, and `PENDING` otherwise. The actual review result is recorded by the dashboard admin API or
`hyena-dashboard-admin review` in the DB `report_reviews` and the history table `report_review_events`.

## Storage

### PostgreSQL

Production uses PostgreSQL inside the container, and the data is in `/workspace/postgres/data` (LUKS disk).
The production path uses these tables.

| Table | Used by |
|---|---|
| `jobs` | Job queue and leases |
| `artifacts` | Artifact metadata recorded by collection, ingest, and selftest (including `artifact_reference`) |
| `collector_checkpoints` | npm feed position |
| `admin_accounts` · `admin_sessions` · `admin_login_events` | Dashboard admin accounts, sessions, and login records |
| `report_reviews` · `report_review_events` | Human review results and history |
| `report_drafts` · `report_draft_events` | Submission drafts for reporting and their history |

The schema also has `raw_events`, `package_versions`, `pipeline_runs`, and `analysis_runs`, but the current production path does not write to
these tables. Verdicts and evidence are in the report JSON, not the DB.

### Quarantine and ArtifactStore

The collection boundary uses an `ArtifactReference` identified by `sha256:<digest>` after verification and a logical
`artifact://quarantine/...` URI. `LocalArtifactStore` handles `.partial` writes,
size and SHA-256 verification, atomic publish, deduplication, quotas, and protection of partial files under an active lease.
`ArtifactManifest` holds no actual file path. The Preparer and DAST receive verified bytes only through the
`ArtifactStore` injected by the composition root. A store root or
DAST work path is rejected unless it is under the `data/` directory.

In production, quarantine is on the analysis VM's LUKS2 data disk (`/workspace/data/quarantine`). Collected
packages are not uploaded to object storage.

### Reports

Reports are a flat directory, `/workspace/data/reports/<report_id>.json`. `prune` does not delete reports; it compresses to `.json.gz`
only those that are a day old and whose export and notification have finished. The dashboard and `notify` read this tree, and
the dashboard reads both formats.

### What leaves the system

`export` and `backup` encrypt report bundles and DB dumps with AES-256 and upload them with `gcloud storage`.
Remote objects are only created, never deleted or overwritten. Files under quarantine and files that look like package archives
are not skipped; they are rejected. `restore` is the reverse direction and accepts only report JSON.

## DAST safety boundary

DAST execution is disabled by default. A worker enables DAST only when it has **all** of the attestation file, the preflight report, the runtime path, the work path, and the run budget,
and it refuses to start if even one is missing. Once enabled, it builds a `DastSafetyProfile` for each executor
(`multipass-npm`, `multipass-pypi`) from the attestation and preflight results. The executor names keep
`multipass` for compatibility with attestation records, and the actual transport is decided by `HYENA_DAST_TRANSPORT`.

- **Attestation**: the automatic attestation reads the isolation settings directly on the DAST VM and writes no file if even one differs from
  what is expected. To execute a collected package, the attestation must be for the `dedicated-linux-sandbox-vm` profile.
- **Candidate selection `dast-eligibility-v4`**: selects using SAST evidence only and rejects input mixed with evaluation labels. A package is selected
  if it has any of: severity HIGH or above, a risk tier or hint, a signal that cannot be seen statically (`dependency-only-delivery`), or a complete static behavior chain.
  If it has none, it is selected when a "when does it run" signal (install lifecycle hook, PyPI install hook, etc.) and a "what does it do once run"
  signal (spawn, eval, base64 decoding, etc.) are both present. For npm, two paths are added: a risky behavior alone that the require probe
  reaches, and an install trigger alone without behavior.
- **Safety profile**: Linux runtime, isolated runtime, no Docker socket, mount restrictions, non-root, capabilities dropped,
  read-only root, resource limits, metadata endpoint blocked, no credentials, egress blocked, sinkhole only, per-run
  network and workspace, cleanup verified, synthetic smoke passed, run within the approved number of runs. If even one is missing, the result is `BLOCKED` and
  the executor is not called. Details are in the [DAST Safety Gate](security/dast-safety-gate.md).
- **Transport**: production uses ssh. `hyena-pod` uses an `ssh_config` with the `hyena-dast` alias, and the `ProxyCommand`
  `hyena-iap-proxy` finds the instance currently running in the managed group, pins the host key from guest attributes,
  and connects through an IAP tunnel (or the internal IP when `HYENA_DAST_ROUTE=internal`). Host key checking stays strict,
  and no key is learned from the connection. The several ssh and scp calls of one DAST run share one connection through ControlMaster.
  If nothing is configured, the default transport is local multipass, and if the configured transport fails, it does not fall back to another transport.
- **Runtime sync**: the DAST VM boots with the runtime baked into its image, so after preemption anything uploaded later is gone.
  So every time it starts, `hyena-pod` pushes the runtime in its image to the VM. The sync script changes only files that differ,
  does not delete files that exist only on the VM but just reports them, and converts CRLF to LF when sending.
- **`sandbox-guard`**: as described above, it notices a VM replacement through `boot_id` and restarts the container. When the worker
  stops first because the VM is gone, the consecutive-failure limit catches it.
- **VM layout variables**: `HYENA_DAST_VM_HOME` (default `/home/ubuntu`) and `HYENA_DAST_VM_LAYOUT` decide where the runtime lives in the VM.
  `flat` (the module default, local multipass VM) is `<home>/dast-npm-fresh` and `<home>/dast-pypi-fresh/PyPI`,
  and `shared` is `<home>/dast/npm`, `<home>/dast/PyPI`, `<home>/dast/scripts`, and `<home>/dast/dast_common`.
  On the cloud path, `hyena-pod` fills in `HYENA_DAST_TRANSPORT=ssh`, `HYENA_DAST_VM_LAYOUT=shared`,
  `HYENA_DAST_VM_HOME=/home/hyena`, and `HYENA_DAST_VM_NAME=hyena-dast` as defaults (values given by the operator take precedence).
  For a local VM, specify the name and path with `HYENA_DAST_VM_NAME`, `HYENA_DAST_VM_REPO`, and `HYENA_DAST_PYPI_VM_REPO`.
- **Subnet pool**: the per-run Docker network subnet is not left to Docker IPAM; it is picked from the `10.86.x.0/24` (npm) and `10.87.x.0/24` (PyPI)
  pools, and before picking, the machine's actual interface addresses are checked for overlap. If an overlapping range is taken, the VM's own
  gateway is hidden and the connection drops.

The boundaries and observed items of the runtime itself are in [DAST execution boundary](../modules/dast/README.md).

## LLM boundary

The client in `modules/llm` uses an OpenAI-compatible API and supports two dialects, `llama.cpp` (default) and `vllm`
(`HYENA_LLM_SERVER_DIALECT`). The sampling fields and the `response_format` spelling differ per dialect, so both are included in the config hash.

- By default only loopback addresses are allowed. Other addresses are used only when `HYENA_LLM_ALLOW_REMOTE_SERVER` is on,
  and then both HTTPS and an API key (`HYENA_LLM_API_KEY`) are required, because the request body contains excerpts of the package
  under analysis. The reference setup uses this remote path (vLLM on a GPU host).
- If `HYENA_LLM_BASE_URL` is missing, the model is not called and a deterministic stub verdict (`insufficient_evidence`) is returned.
- Model input has `sample_id`, `ground_truth`, `malware_type`, `dataset_category`, `repository_path`,
  `source_path`, and storage-location identifiers such as artifact URI, download URL, and `artifact_reference` removed. Package
  text is treated as material to analyze, not as instructions.
- The raw verdict and the final verdict after verification rules are stored separately. How the final verdict is derived is described in the
  [verdict policy](verdict-policy.md).

## Dashboard

`apps/dashboard-api` (FastAPI) serves the static screens of `apps/dashboard`. Report listing, summaries, and per-report lookup
read the report directory.

- The screens receive only server-aggregated statistics and the summary of the current page from `/api/dashboard/*` (`overview`, `reports`, `packages`, `reports/{id}/context`),
  and receive the full report from `/api/reports/{id}` when a report is opened (`apps/dashboard-api/src/hyena_dashboard_api/queries.py`). The summary snapshot is refreshed only when there is a query, and is written to a disk cache
  (`HYENA_DASHBOARD_SUMMARY_CACHE`) so a restart does not reread all reports.
- The older paths `/api/reports` (page-based, ETag·304) and `/api/reports/summary` also remain. The full summary JSON is
  built only when `/api/reports/summary` is actually requested. For details see [Dashboard](../apps/dashboard/README.md).
- There are two authentication modes. With `HYENA_DASHBOARD_LOGIN=accounts`, anyone can view read-only, and admins
  log in through a popup on the screen (session cookie + CSRF token, lockout, new-address login alert). There is no sign-up for accounts; they are
  created with `hyena-dashboard-admin`. Admins record review results and submission drafts for reporting. A draft sends nothing to the registry. Otherwise
  shared Basic authentication is used, and binding outside loopback requires a password.
- A relay can forward port 8000 of the analysis VM's internal IP as public HTTPS.

For details see the [Dashboard contract](../apps/dashboard/README.md).

## Module boundaries

```mermaid
flowchart TB
    WORKER["apps/worker<br/>Composition root<br/>(hyena-pod · hyena-worker)"]
    ORCH["apps/orchestrator<br/>Analysis composition library · hyena-analyze"]
    DASHAPI["apps/dashboard-api<br/>FastAPI"]
    DASH["apps/dashboard<br/>Static UI"]

    COL["modules/collector"]
    PRE["modules/preparer"]
    SAST["modules/sast"]
    DAST["modules/dast"]
    LLM["modules/llm"]
    REPORTER["modules/reporter"]

    CONTRACTS["packages/contracts<br/>The only shared data model"]
    PIPELINE["packages/pipeline<br/>job·lease·DB·ArtifactStore"]

    WORKER --> COL
    WORKER --> ORCH
    WORKER --> PIPELINE
    WORKER -.-> DAST
    WORKER -.-> LLM
    WORKER -.-> PRE

    ORCH --> PRE
    ORCH --> SAST
    ORCH --> DAST
    ORCH --> LLM
    ORCH --> REPORTER
    ORCH --> PIPELINE

    DASHAPI --> PIPELINE
    DASHAPI --> REPORTER
    DASHAPI -->|"Serves static files"| DASH

    COL --> PIPELINE
    PRE -.-> PIPELINE
    DAST -.-> PIPELINE

    COL --> CONTRACTS
    PRE --> CONTRACTS
    SAST --> CONTRACTS
    DAST --> CONTRACTS
    LLM --> CONTRACTS
    REPORTER --> CONTRACTS
    PIPELINE --> CONTRACTS
```

Solid lines are dependencies declared in `pyproject.toml`; dotted lines are dependencies the code imports but does not declare.
`apps/orchestrator` does not depend on the Collector. Collection is
handled by the worker's `poll` and `collect` roles, and the orchestrator analyzes one already collected artifact.

- `packages/contracts`: the only cross-module data models and JSON Schema
- `packages/pipeline`: job, lease, and DB models, allowed stage transitions, `ArtifactStore`, review and account storage
- `modules/*`: one-shot analysis modules that reference only contracts (and the `ArtifactStore` from pipeline)
- `apps/orchestrator`: the library that assembles analysis stages, and a single-run CLI. It does not depend on the Collector
- `apps/worker`: the production composition root. It assembles collector, orchestrator, and pipeline and starts the role daemons
- `apps/dashboard-api`: the report API and admin features, depending on contracts, pipeline, and reporter
- `apps/dashboard`: the screens that consume `AnalysisReport`

In some places the declarations and the actual imports disagree. `apps/worker` imports `hyena_dast`, `hyena_llm`, and `hyena_preparer` directly,
but does not declare them in `pyproject.toml`, and `modules/preparer` and `modules/dast` also import `hyena_pipeline`
(`ArtifactStore`) without declaring it. In a workspace install they are all installed together, so the gap does not show.

The collector's own database models are not copied. Collector output is normalized to `ArtifactManifest`,
and DAST/SAST internal results are always converted to `SignalBundle`.

## Current implementation status
| Area | Status | Notes |
|---|---|---|
| Shared contracts/schema | Implemented | Includes evidence ID and provenance validation |
| Collector | Implemented | Two feeds: npm replicate `_changes` (resumes from a checkpoint) and PyPI RSS. Real collection turns on only when both `HYENA_COLLECTOR_MODE=artifact-fetch` and `HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED` are set |
| SAST npm/PyPI | Implemented | Scans even unreferenced files |
| DAST adapter/runtime | Implemented | Runs only after passing attestation, candidate selection `dast-eligibility-v4`, and the safety profile. The cloud setup uses ssh (IAP or internal IP); local uses multipass |
| LLM | Implemented | raw/final separation, observation-based rules. llama.cpp and vLLM dialects; remote only over HTTPS and only when explicitly turned on |
| Reporter | Implemented | Includes processing time, errors, limitations, and human review status |
| Orchestrator | Implemented (library) | The worker calls it through `start_analysis` and `finish_analysis` |
| Daemon (worker) | Implemented | `hyena-pod` manages PostgreSQL, roles, and monitoring in one container. On consecutive DAST failures, an exhausted execution budget, or a DAST VM replacement, it exits with code 75 and the container restarts |
| Dashboard | Implemented | Read-only for visitors; after administrator login, reviews and submission drafts are recorded. Public HTTPS can go through a relay |
| Cloud deployment | Implemented | Reference layout: an analysis VM, a DAST VM, and a GPU host for the model server |

Execution scope: collected packages (including malicious samples) are executed **only inside the DAST VM (a dedicated Linux VM +
gVisor + sinkhole network)**, and are never installed, imported, or run on the analysis VM or a development PC. The analysis VM
keeps the received bytes in quarantine and does only unpacking and static analysis.
