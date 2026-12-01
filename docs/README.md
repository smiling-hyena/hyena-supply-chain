# Documentation index

This is the entry point to the documents in this repository. Find what you need in the tables below.
When you add a new document, **add one line to this index in the same commit**. The naming and location rules are at the bottom.

## Start here

| What you want to know | Document |
|---|---|
| Project overview and how to run it | [README](../README.md) |
| Contribution rules (branches, commits, checks) | [CONTRIBUTING](../CONTRIBUTING.md) · coding agent rules: [AGENTS](../AGENTS.md) |
| How the system is evaluated | [Evaluation methodology](evaluation/README.md) |
| How final verdicts are produced | [Verdict policy](verdict-policy.md) |

## Structure and design

| Document | Contents |
|---|---|
| [architecture](architecture.md) | Current structure: deployment, pod roles and startup order, analysis path, job queue, storage, DAST and LLM boundaries, dashboard |
| [Dashboard pipeline wiki](../apps/dashboard/README.md#pipeline-wiki) | Per-stage detailed description, structure diagrams, SAST rule list, implementation basis and how to update it |
| [llm-evaluation-preparation](llm-evaluation-preparation.md) | Preparation for LLM evaluation and tuning |

## Evaluation and policy

| Document | Contents |
|---|---|
| [evaluation/](evaluation/README.md) | Evaluation methodology: what is measured, sample axes, rules for honest measurement. Benchmark results are not published |
| [verdict-policy](verdict-policy.md) | How the final verdict is derived from the raw model verdict and the signals |

## Operations

| Document | Contents |
|---|---|
| [live-run-runbook](live-run-runbook.md) | Procedure for running the full pipeline, including the collector |

## Security

| Document | Contents |
|---|---|
| [security/dast-safety-gate](security/dast-safety-gate.md) | Safety check before DAST execution |
| [security/local-quarantine-architecture](security/local-quarantine-architecture.md) | Local quarantine architecture |
| [security/malware-artifact-runbook](security/malware-artifact-runbook.md) | Handling malicious samples and incident response |

---

## Documentation rules

### Names

| Kind | Format | Example |
|---|---|---|
| Root convention files | Uppercase names only, the ones GitHub and tools recognize | `README.md` · `CONTRIBUTING.md` · `AGENTS.md` · `LICENSE` · `SECURITY.md` |
| All other documents | `lowercase-kebab.md` | `architecture.md`, `security/dast-safety-gate.md` |
| Folder entry point | `README.md` | `evaluation/README.md` |

- Use English names only. No spaces, underscores, or uppercase. No version suffixes such as `-v2`:
  when a new version appears, replace the old document.
- The date is the day the event happened. If it spans several days, the start date.
- Inside a folder, do not repeat the folder name (`security/dast-safety-gate.md`, not `security/security-dast-safety-gate.md`).

### Location

| Where | What |
|---|---|
| Repository root | Convention files only. `AGENTS.md` stays at the root because coding agent tools look for it only there |
| Top level of `docs/` | Project-wide guides, the verdict policy, this index |
| `docs/security/` | Guides by area |
| `docs/evaluation/` | Evaluation methodology: entry point `README.md` |
| `modules/*/` etc. | Documentation for that module only (`README.md` and lowercase-kebab documents) |

Open an issue before adding a new top-level folder.

### Guides and retirement

- When a **guide** is superseded or its purpose ends, add one line right under the title.
  In the same commit, fix the links in the guides that pointed to it.

  ```markdown
  > **Superseded YYYY-MM-DD** → [document to read instead](path). One-line reason. The text below is kept as a record.
  > **Retired YYYY-MM-DD**: One-line reason. No document to read instead. The text below is kept as a record.
  ```

- Do not edit the body of a retired guide.
- A guide that is still cited but has not changed in over a month is not a retirement candidate. Ask a maintainer to review the content.
- Repository documents do not describe internal working methods. Describe roles and content.
- When you move or rename a document, fix the references (links and paths in the text) in the same commit.
