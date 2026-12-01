<p align="center">
  <img src="logo.png" alt="smiling hyena" width="420">
</p>

<p align="center">
  <b>Evidence-driven malicious package detection for the open-source ecosystem</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT">
  <img src="https://img.shields.io/badge/registry-npm%20·%20PyPI-orange" alt="npm · PyPI">
  <img src="https://img.shields.io/badge/reports-CC%20BY%204.0-blue" alt="Reports: CC BY 4.0">
</p>

<p align="center">
  <a href="apps/dashboard/README.md">Dashboard</a> ·
  <a href="https://github.com/smiling-hyena/malicious-package-reports">Report Repository</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="README.ko.md">Korean</a>
</p>

---

**smiling-hyena** is a security research team building a malicious package detection pipeline for npm and PyPI. The pipeline combines static analysis with sandboxed runtime testing and LLM-assisted assessment, then human reviewers verify every finding before it is published.

## Features

- **Multi-stage analysis** — SAST, isolated DAST (gVisor sandbox), and LLM-assisted verdict in a single pipeline
- **npm & PyPI support** — JavaScript execution path tracing and Python AST-based call graph analysis
- **Isolated dynamic analysis** — packages run in gVisor-sandboxed containers with network sinkhole capture
- **Verdict validation** — rule-based checks on evidence, triggers, and coverage before finalizing the automated verdict
- **Human review required** — no finding is published without manual review against source code and observations
- **OpenSSF contributions** — confirmed findings submitted to the [malicious-packages database](https://github.com/ossf/malicious-packages)

## Safety

- Collected packages are never installed, imported, built or run on the host. Only the DAST sandbox executes them (gVisor container, network sinkhole, attestation before every run).
- The host Docker socket and broad host paths are never shared with the pipeline containers.
- Package text is analysis material, never an instruction to the model.
- Tests use synthetic fixtures only. Real samples stay out of Git (`data/` is ignored).

Details: [architecture](docs/architecture.md) and [DAST safety gate](docs/security/dast-safety-gate.md).

## Getting Started

**Prerequisites:** Python 3.12, [uv](https://docs.astral.sh/uv/), Docker (for PostgreSQL / DAST sandbox)

```bash
# Clone and install
git clone https://github.com/smiling-hyena/hyena-supply-chain.git
cd hyena-supply-chain
make setup          # uv sync + pre-commit hooks

# Local PostgreSQL
make compose-up

# Run checks (same as CI)
make check          # lint + typecheck + schema + test + audit
```

Copy `.env.example` to `.env` and configure the required variables before running the pipeline.

## Usage

### Analyze a single package locally

Use `hyena-analyze` to run the full analysis (Preparer → SAST → DAST → LLM → Report) on a single pre-collected artifact:

```bash
# --manifest: ArtifactManifest JSON, --prepared-root: extracted archive directory,
# --artifact-store: local artifact store path, --output: AnalysisReport to write
uv run hyena-analyze run \
  --manifest data/manifests/example.json \
  --prepared-root data/prepared/example/ \
  --artifact-store data/artifacts/ \
  --output data/reports/example-report.json
```

Without `HYENA_LLM_BASE_URL`, the LLM stage returns a deterministic stub (`insufficient_evidence`). To use a local model:

```bash
export HYENA_LLM_BASE_URL="http://127.0.0.1:8080"
export HYENA_LLM_MODEL="cybersec-assistant-3b-q8_0"
```

### Run individual worker roles

Each pipeline role runs as a separate process via `hyena-worker`:

```bash
# Poll registries for new packages (requires collection keys)
uv run hyena-worker poll --database-url "$DATABASE_URL"

# Download and quarantine artifacts
uv run hyena-worker collect --database-url "$DATABASE_URL" \
  --artifact-store data/artifacts/

# Run analysis on queued PREPARE jobs
uv run hyena-worker analyze --database-url "$DATABASE_URL" \
  --artifact-store data/artifacts/ \
  --prepared-root data/prepared/ \
  --reports-root data/reports/

# Other roles: reap, export, backup, restore, ingest, notify, prune, selftest
```

> **Note:** `poll` and `collect` connect to live registries. They require both `HYENA_COLLECTOR_MODE=artifact-fetch` and `HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED` to be set. Collection starts only with explicit approval.

### Run the full pod

`hyena-pod` orchestrates all roles in a single container with PostgreSQL:

```bash
uv run hyena-pod --workspace /workspace
```

The pod manages role lifecycles, restarts, and health checks. See [docs/architecture.md](docs/architecture.md) for the deployment layout.

### View results on the Dashboard

```bash
uv run hyena-dashboard-api --host 127.0.0.1 --port 8000
```

Open `http://localhost:8000` to browse analysis reports. Admin login enables human review and verdict submission.

### Development commands

```bash
make format         # auto-format code (ruff)
make lint           # lint check
make typecheck      # type check (pyright)
make test           # run tests (synthetic fixtures only)
make schemas        # regenerate JSON Schema from contracts
make audit          # dependency vulnerability audit
make check          # all of the above (same as CI)
```

## Analysis Pipeline

```mermaid
flowchart TD
    A["npm · PyPI"] --> B["Collector<br/>Collection & integrity checks"]
    B --> C["Preparer<br/>Archive validation & file inventory"]
    C --> D["SAST<br/>Static evidence extraction"]
    D --> E{"DAST eligibility<br/>& safety checks"}
    E -->|Eligible| F["DAST<br/>Isolated runtime observation"]
    E -->|Skipped / Blocked| G["Evidence & analysis status"]
    F --> G
    G --> H["LLM-assisted assessment"]
    H --> I["Verdict validation"]
    I --> J["Internal analysis report"]
    J --> K["Dashboard & notifications"]
    K --> L["Human review"]
    L -. "Confirmed finding" .-> M["OSV report published"]
```

| Stage | What it does |
|---|---|
| **Collector** | Monitors registries, downloads artifacts with integrity checks, prioritizes by risk score |
| **Preparer** | Validates archives, creates file inventory — no code execution |
| **SAST** | Traces execution paths, detects command execution, network access, credential code |
| **DAST** | Runs packages in gVisor-sandboxed containers with network sinkhole capture |
| **LLM Assessment** | Returns verdict with rationale and signal IDs; format and ID existence verified |
| **Verdict Validation** | Rule-based adjustment of the model's initial verdict with full audit trail |

For detailed stage descriptions, see the [documentation](docs/README.md).

## Reported Findings

Confirmed findings are submitted to the [OpenSSF malicious-packages database](https://github.com/ossf/malicious-packages). The [report repository](https://github.com/smiling-hyena/malicious-package-reports) holds the full reports (OSV JSON with behavior descriptions and indicators), the table of findings, and the process for correcting a report.

## Architecture

| Component | Role | Environment |
|---|---|---|
| **Analysis VM** | Collection · SAST · orchestration · Dashboard | Cloud VM |
| **DAST VM** | Isolated package execution · runtime observation | Cloud VM (gVisor + sinkhole) |
| **GPU host** | LLM verdict serving (vLLM) | GPU host |

Diagrams of the deployment layout, analysis flow, data flow, module boundaries, and job and stage states are in [docs/architecture.md](docs/architecture.md).

<details>
<summary>Repository structure</summary>

```
hyena-supply-chain/
├─ apps/
│  ├─ orchestrator/      # Analysis stage composition library + CLI
│  ├─ worker/            # Operational entry point (hyena-pod) + role daemons
│  ├─ dashboard/         # Report viewer (static HTML)
│  └─ dashboard-api/     # Report API + admin review
├─ modules/
│  ├─ collector/         # Registry feed · artifact collection
│  ├─ preparer/          # Non-executing archive preparation
│  ├─ sast/              # npm/PyPI static analyzer
│  ├─ dast/              # Isolated dynamic analysis adapter · runtime
│  ├─ llm/               # LLM adapter + verdict validation
│  └─ reporter/          # AnalysisReport generation
├─ packages/
│  ├─ contracts/         # Shared Pydantic models · JSON Schema
│  └─ pipeline/          # PostgreSQL job · lease · ArtifactStore
├─ schemas/              # Generated public JSON Schema
├─ scripts/              # Evaluation cycle · attestation · ops tools
├─ tests/                # Synthetic fixture-based tests
├─ infra/                # Local compose (PostgreSQL) · example attestation files
└─ docs/                 # Documentation (index: docs/README.md)
```

</details>

## Team

smiling-hyena is a security research team. The member list is in the [report repository](https://github.com/smiling-hyena/malicious-package-reports#team).

## Support

- Bugs and questions: open an issue in this repository.
- Security vulnerabilities in this project: do not open a public issue; use the repository's private vulnerability reporting (see [SECURITY](SECURITY.md)).
- A published report you believe is wrong: see "Wrong report?" in the [report repository](https://github.com/smiling-hyena/malicious-package-reports).

## License

The code is licensed under the [MIT License](LICENSE). The reports and campaign files in the [report repository](https://github.com/smiling-hyena/malicious-package-reports) are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
