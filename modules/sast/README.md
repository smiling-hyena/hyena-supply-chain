# SAST

This is Hyena's static analysis module for npm and PyPI supply-chain packages. It analyzes the files and manifests of an unpacked package
without installing or running it, and produces the shared `SignalBundle`. DAST uses the result
to choose what to run, and the LLM uses it for its final judgment.

This module is the unit in which SAST is developed and verified independently inside the Hyena repository.

- `modules/sast/src/hyena_sast`: npm and PyPI static analyzers and the CLI
- `packages/contracts/src/hyena_contracts`: the single implementation of the input and output contracts between modules
- `modules/preparer/src/hyena_preparer`: the non-executing unpacker that produces the SAST input (`PreparedArtifact`)
- `scripts`: repository-wide benchmark harnesses for DataDog malicious samples and a benign PyPI proxy

## Processing flow

```text
PreparedArtifact
       │
       ▼
  ecosystem branch
   ├─ npm  ─┬ install hook tracing ─┬ pattern analysis ──┐
   │        └ entry reachability ───┘                    │
   └─ PyPI ─ Python AST analysis ─ flow joining ─────────┤
                                                         ▼
                                                   SignalBundle
                                                         │
                                                      DAST / LLM
```

SAST uses the shared contracts of `hyena-contracts` for its input and output.

- Input: `PreparedArtifact`
- Output: `SignalBundle`
- Supported ecosystems: `npm`, `pypi`
- Analysis target: a package unpacked to a local `file://` path

Analysis starts when `PreparedArtifact.outcome` is `succeeded`. The analyzer for the ecosystem
collects signals from the package and returns all of them tied to the same `artifact_id` and `run_id`.

## Module layout

| File | Role |
| --- | --- |
| `src/hyena_sast/analyzer.py` | Ecosystem branching, npm analysis, shared signal generation, scan scope and limit signals |
| `src/hyena_sast/pypi.py` | Analysis of PyPI build code and Python source |
| `src/hyena_sast/pypi_rules.py` | PyPI rule catalog (rule ID, description, version, payload schema). It owns identifiers, not verdicts |
| `src/hyena_sast/pypi_install_hooks.py` | Chain rules that start at install hooks (`pypi-chain.v1`). No file I/O; it only takes source that has already been read |
| `src/hyena_sast/pypi_build_scripts.py` | Decides which `setup.py` is the distribution's build script |
| `src/hyena_sast/pypi_syntax.py` | Python parser that also reads syntax newer than the running interpreter |
| `src/hyena_sast/pypi_function_bindings.py`, `pypi_interprocedural_files.py`, `pypi_file_payloads.py` | Linking PyPI function calls and tracing file write -> execution flows |
| `src/hyena_sast/npm_manifest.py` | `package.json` loading and npm install hook extraction |
| `src/hyena_sast/npm_script_resolver.py` | Recovering the path from an npm install hook to the executed file |
| `src/hyena_sast/npm_build_resolver.py` | Resolving npm's implicit `node-gyp` install path |
| `src/hyena_sast/npm_patterns.py` | npm detection patterns, signal tiers, and ruleset hash calculation |
| `src/hyena_sast/npm_lexer.py`, `npm_jsast.py` | Masking JS comment and string ranges; using the syntax tree to judge the nature of a match location and the flow of values |
| `src/hyena_sast/npm_observations.py` | Limited AST observations about destinations, browser data, and module writes. They are evidence the consumer sees, not a new verdict threshold |
| `src/hyena_sast/bundles.py` | Detects whether a file was produced by a bundler |
| `src/hyena_sast/guards.py` | Records guard conditions next to the line that raised a signal |
| `src/hyena_sast/first_party.py` | Domains the distribution declares about itself, and opt-out telemetry |
| `src/hyena_sast/npm_entry_resolver.py` | Collects files reachable from the package entry (stage 2 scope) |
| `src/hyena_sast/npm_attack_phases.py` | Mapping from MITRE technique to tactic to attack phase |
| `src/hyena_sast/source_text.py` | Source encoding detection (NUL bytes in UTF-16 are not treated as binary) |
| `src/hyena_sast/code_context.py` | Code excerpts shown on screen. It does not touch the detection evidence (`evidence`) |
| `src/hyena_sast/rule_source.py` | Records the analyzer source once per fingerprint (sha256), not once per bundle |
| `src/hyena_sast/typosquat.py` | Detects name squatting by edit distance to a list of popular packages |
| `src/hyena_sast/registry_history.py` | Converts the registry history the collector read into a `registry-history` signal |
| `src/hyena_sast/cli.py` | CLI that processes a single `PreparedArtifact` |

## npm analysis

The npm analyzer covers two layers of scope.

| Scope | Starting point | When it runs |
| --- | --- | --- |
| Stage 1 | Install hooks in `package.json` | Automatically, on `npm install` alone |
| Stage 2 | `main` / `bin` / `exports` | When the package is **imported** |

Stage 1 has firm evidence, but it cannot see packages that have no hooks at all. Such a package would be
effectively not scanned, yet a result would still be produced, which is why stage 2 exists.

Signals from stage 2 are trusted less than those from stage 1. `child_process.spawn` is suspicious in `postinstall`
but ordinary code in a library body. Each pattern declares `escalates_outside_install`, and **only rules whose benign rate outside install is 0.5% or lower**
keep their tier. The rest are lowered to `context` so they cannot raise a verdict on their own.

Attack phase chains are also computed **only from stage 1 scope signals**. Ordinary library code
routinely spans reconnaissance, execution, and C2.

### 1. Install hook extraction

It reads these lifecycle hooks of `package.json`:

- `preinstall`
- `install`
- `postinstall`
- `prepare`

`prepublish` and `prepublishOnly` are excluded because they are not on the dependency install path.
A `package.json` that contains a UTF-8 BOM is handled the same way.

### 2. Execution path recovery

It parses install commands token by token and follows them to the files that actually get analyzed.

- Running local Node.js files, such as `node setup.js` and `node ./setup`
- Inline code in `node -e "..."` and local file references
- Script chains that continue through `npm run`, `pnpm run`, `yarn`, and `bun run`
- Shell wrappers such as `sh -c` and `bash -c`
- Local shell scripts and relative-path files that are executed directly
- `.js`, `.mjs`, and `.cjs` files with the extension omitted, and `index` files

Script chains are followed up to 5 levels, and circular calls are visited only once. If a resolved path
points outside the package directory, it is not included in the analysis. The `via` of each signal records the path
from the install hook to the file.

```text
postinstall → npm run build → scripts/setup.js
```

### 3. Pattern analysis

It looks for these behaviors in install commands and the files they reach:

- Access to credentials and configuration files
- Outbound transfer and webhook use
- Download-and-execute, `curl | shell`, and remote script execution
- Reverse shells and raw socket connections
- Process execution and system information collection
- Encoding, obfuscation, and dynamic execution
- npm worm-style token theft and republishing

For each pattern, the first match becomes a signal, and the file path, line number, and original code fragment
are kept as evidence. **Matches inside comments, JSDoc, and docstrings are skipped, and matches in executable code are
searched for first.** If a match is not in executable code and appears only in documentation, the evidence is kept but the tier is
lowered to `context`/`low`. A URL that a benign package uses in its own API example and a URL that a malicious package actually connects to
can both hit the same domain list, and the two differ only by location.

The contents of the npm ruleset are included in `ProducerInfo.config_hash`, so you can trace which rules
were used for an analysis.

## PyPI analysis

The PyPI analyzer reads `setup.py`, `setup.cfg`, `pyproject.toml`, and Python source, and distinguishes behavior at build time,
at import time, and at ordinary run time. Python source is parsed into an AST, and call
relationships and value flows are combined to produce signals.

### Analysis entry points

| `entry_point` | Meaning |
| --- | --- |
| `build` | Code run from `setup.py`, registered install commands, or an in-tree build backend |
| `build_metadata` | Build metadata such as `setup.cfg` and `pyproject.toml` |
| `import` | Code reachable at the top level when a module is imported |
| `runtime` | The ordinary execution path of the installed package |
| `development` | Tests, docs, examples, benchmarks, and development scripts |

Development paths are separated into their own entry point so that test URLs, sample tokens, and security examples
do not get mixed with real install behavior.

### Main detection scope

- Build command execution, in-tree build backends, and direct URL dependencies
- Runtime `pip install` and remote package installation
- Process execution, PowerShell encoded commands, and shell decode-and-execute
- Follow-up execution of downloaded files and decoded payloads
- `eval`, `exec`, dynamic import, and obfuscated built-in function calls
- HTTP requests, file uploads, webhooks, public IPs, and temporary tunnel addresses
- Socket connections, reverse shells, and saving a network response to a file and running it
- Access to sensitive information such as environment variables, credential files, and browser cookies
- Flows where sensitive information is passed into the body of a real network request
- Remote command flows where Telegram or Discord input leads to process execution
- Persistence through startup programs, shell init files, and macOS LaunchAgents
- File writes and execution of embedded PE, ELF, and Mach-O payloads

### Flow-based judgment

A string appearing in the code is never enough for a strong signal. These conditions are checked in the code flow,
and the signal is raised only when the behaviors are actually connected:

- It checks whether the file a network response was saved to is the same as the file that gets executed.
- It tracks whether a value read from credentials is passed into a real request body or upload argument.
- It checks whether a decoded function name and a payload merge into the same dynamic call.
- It analyzes only functions that are actually reachable at import time or build time.
- When a registered install/build command calls a package function through a local helper, it follows only the
  synchronous functions that are actually called. It promotes to native payload execution only when, among the platform-specific static paths,
  there is an execution target that exactly matches a PE that is included in the distribution and whose structure has been verified.
- When the collected archive contains both an sdist and a source snapshot and the same module appears several times, it links only when
  exactly one candidate has the longest match of calling file and directory prefix.
- A function, module, or parameter redefined under the same name is not treated as a standard library call.
- IOC strings in docs, tests, and examples are kept separate from the execution context.

This keeps detection rules from being tuned to a specific package name or sample file, and keeps them as reusable behavior
units.

## Signal structure

One detection result is represented by one `SignalEnvelope`.

| Field | Content |
| --- | --- |
| `signal_type` | Detection rule ID |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `confidence` | Confidence in this rule match |
| `evidence` | File path, line number, and original code fragment |
| `payload_schema` | Payload schema per ecosystem and signal type |
| `payload.ecosystem` | `npm` or `pypi` |
| `payload.tier` | The role the signal plays in the verdict |
| `payload.entry_point` | The install, build, or run context the signal started from |

### Signal tiers

`tier` indicates the role a signal plays in the verdict, not how often it occurs.

| `tier` | Meaning |
| --- | --- |
| `high_confidence` | Behavior that is strong on its own, such as worm self-propagation, a reverse shell, or a download-pipe execution |
| `exfil` | Outbound transfer destinations and exfiltration behavior |
| `credential` | Access to tokens, credential files, and secret values |
| `evasion` | Destination hiding and analysis evasion behavior |
| `context` | Supporting circumstances such as system information collection, ordinary process execution, and decoding |

A `context` signal does not raise the npm verdict level on its own. When signals of different roles, such as `credential` and `exfil`,
appear together in the same analysis result, the priority goes up.

The benchmark method for the PyPI analyzer (corpora, safe extraction, and reproduction commands) is in
[`benchmark.md`](benchmark.md).

The PyPI install hook rules (`pypi_install_hooks.py`) start from install/build hooks and track import aliases, same-package
cross-file calls, and limited passing of sensitive values. Only when the trigger, entrypoint, sensitive source, and
network sink are all connected by an AST call path do they produce a `complete: true` signal of `hyena.sast.pypi-chain.v1`.
If there is only an install hook, or there is no sink connection, it is not promoted to a complete chain.
A wheel does not run `setup.py` at install time, so the install hook rules apply only to sdists, and hook source is not read from wheels.

However, **when signals span different attack phases**, it is judged as a chain, not as the sum of individual behaviors. Even with `context`
signals only, if reconnaissance, execution, and exfiltration all appear together, the verdict goes up. Benign packages
rarely span more than one phase.

If the major of the declared version is 90 or higher and below 1990, an `implausible-version` signal (`context`, `low`)
is emitted. This is the shape of a dependency confusion package that sets an abnormally high version to beat an internal registry version,
and it is one of the few signals that hold from the manifest alone, without a payload. The upper bound
of 1990 is there to exclude calendar versions (such as `2026.7.22`), the only benign case where a high major appears.

If a package name is within edit distance 1 to 2 of any name in the curated popular package list (`typosquat.py`),
a `typosquat-name` signal (`context`, `low`) is emitted. It is meant for packages whose name is itself the attack,
such as the `cloude-code` kind, which has no SAST signals of its own. It applies to both
npm and PyPI. The scope is deliberately narrow: scoped npm names and names that are already in the list
are exempt, and PyPI `_`/`.`/`-` variants are exempt because they are the same project (PEP 503).
Prefix squatting such as `chai-set` cannot be told apart from legitimate naming (`react-*`, `lodash-*`), so it is not
covered. Examples of what it catches: `naniod`→`nanoid`, `cloude-code`→`claude-code`, `s4transfer`→`s3transfer`.

If `preinstall` exists, the required number of phases is lowered by one, because it is the slot that runs first and unconditionally, ahead of
the other hooks. But **its existence alone does not raise the verdict**. Otherwise the verdict would become a
prior probability instead of evidence.

### Payload schemas

| Schema | Use |
| --- | --- |
| `hyena.sast.npm-pattern-hit.v1` | npm pattern detection result |
| `hyena.sast.npm-lifecycle-trigger.v1` | npm install hook and command record |
| `hyena.sast.npm-summary.v1` | npm analysis score and aggregate result |
| `hyena.sast.npm-manifest-anomaly.v1` | Signals that hold from the npm manifest alone (for example `dependency-only-delivery`) |
| `hyena.sast.first-party.v1` | First-party domains and telemetry that the package declares about itself |
| `hyena.sast.pypi-signal.v1` | PyPI static analysis result |
| `hyena.sast.npm-data-flow.v1` | In npm, a flow where a sensitive value goes out to the network (stamped on the line where the value goes out) |
| `hyena.sast.pypi-chain.v1` | The install hook -> sink chain of the PyPI install hook rules |
| `hyena.sast.registry-history.v1` | Registry history (publish history, publisher, provenance changes) |
| `hyena.sast.scan-skipped.v1` | Record of unanalyzed files and scope for npm and PyPI |

### npm summary signal

When at least one signal is produced for npm, `sast-summary` is added with them.

- `sast_score`: priority for handing the package to follow-up analysis
- `verdict_hint`: `escalate_to_dast` or `high_confidence_malicious`.
  **If no reason to raise is found, this key is not included**, because it would be an assertion of absence.
  There is a measured result that giving an LLM-assisted code review a context asserting "no vulnerabilities"
  lowers the model's detection rate by up to 93.5 percentage points (arXiv:2603.18740). The opposite direction is much smaller, at
  +0.8 to 13.6 percentage points. If the key is absent, read it as **"no reason to raise was found"**, not "safe"
- `tier_counts`: number of signals per tier
- `attack_phases`: the attack phases the signals span together (`early`/`mid`/`late`).
  MITRE techniques are grouped into tactics, and tactics into phases
- `meta.file_count`: number of files analyzed
- `meta.has_install_script`: whether an install hook exists
- `meta.dependency_count`: number of runtime dependencies
- `meta.skipped`: files that could not be read or exceeded a limit

`sast_score` is not a malicious probability. It is a value for sorting which targets DAST and the LLM should check first.
`install-lifecycle-trigger` is a factual signal that records the existence of an install hook, so it is
excluded from the score and tier counts.

### Flow signals stamped on the line where the value goes out

`credential-flows-to-network` and `sensitive-file-flows-to-network` are stamped not on the line that reads the sensitive value but on the
**line where the value goes out (the sink)**. The payload schema is `hyena.sast.npm-data-flow.v1`, and
`payload.flow` holds the three values below. To tell this apart from a read and a send merely being in the same file,
it records only that "the value actually reaches the destination".

| Field | Content |
| --- | --- |
| `carried_in` | Which part of the call the value is carried in. A list of `url`, `headers`, `body`, `other` |
| `destination_origin` | Where the destination comes from. `literal` (a value written in the code), `env` (environment variable or run argument), `parameter` (function argument), `unknown` (could not be determined) |
| `destination_host` | The destination host. Only when it can be determined |

These signals are not included in the score and tier counts (`scored=False`). The next stage reads the facts in the payload.

### Other signal types

| Signal | Meaning |
| --- | --- |
| `decoded-payload-flows-to-exec` | A decoded value flows into code execution (`context` tier, severity `medium`) |
| `network-call-dynamic-destination` | A network API call whose destination could not be resolved |
| `network-call-relative-destination` | A network API call whose destination is a relative path |
| `shell-tcp-connect` | A shell attempt to connect to `/dev/tcp/host/port` (loopback excluded). It does not check whether reverse shell input and output are wired up |
| `obfuscated-literal-execution` | An obfuscated string of the `_0x…` form is included in the input of dynamic code execution (`evasion` tier, severity `high`) |

The two `network-call-*` signals are **observations** produced by `npm_observations.py`. They are evidence
the consumer sees and not a new verdict threshold. Package code is only parsed and never executed, and even strings written as integer bytes
are decoded without evaluating any JS.

### How code excerpts are stored

The code excerpt attached to a signal is for display, and the detection evidence (`evidence`) is not changed.

- When a `sast-summary` signal exists, the same excerpts are placed **only once** in that signal's `payload.code_contexts` (each with an `id`),
  and individual signals keep only `context_ids` and `context_highlights` (`id`, `match_start/end`, `highlight_start/end`).
- When there is no `sast-summary`, each signal carries its own `code_contexts` as before.
- When an excerpt cannot be produced, the reason is stated explicitly in `code_context_unavailable`.
- Storing the excerpts once makes signal bundles much smaller. The effect on SAST CPU time depends on the ecosystem and the
  configuration, so it is not stated here as a figure.

### Rule source reference

The report keeps not the body of the analyzer source (the rule source) but only a sha256 reference, in `sast-summary.payload.rule_source_snapshot`.
This avoids repeating several hundred KB in every bundle for the same analyzer version.

- When you need the body, `hyena-sast rule-source --out <directory>` exports `<sha256>.json.gz`, one file per fingerprint.
- `hyena-sast run --include-rule-source-data` puts the body into the summary as before.
- For how the dashboard finds this reference, see the [Dashboard README](../../apps/dashboard/README.md).

### Scanning unreferenced files

It also reads code files (`.js`, `.cjs`, `.mjs`,
`.ts`, `.sh`, `.py`, and so on) that are in the shipped package but are reached neither from a hook nor from an entry. `node_modules` and test directories are excluded.
In a call that turns off stage 2 (entry reachability) (`entry_depth=0`), this scan is turned off as well.

When only the reachable scope is examined, a package can produce no signal at all with 0 files read. When there is no hook and `main` is missing, or
the file `main` points to does not actually exist, the number of reachable files is 0, and an empty bundle reads as "everything
was read and there was nothing". In real malicious packages the payload is often in unreferenced files such as `auto.js` and `router_init.js`,
so widening the scope lets patterns fire on them.

Since these files have no evidence of being reached, the same conservative handling as stage 2 applies: unless the rule is one that escalates outside install,
it is lowered to `context`. Even when lowered, the signal stays, and it is used for DAST candidate selection and for the LLM's combined
judgment.

### Files that could not be analyzed

When a file read fails or a size limit is exceeded, a `sast-scan-skipped` signal is produced.

- Read limit per file: 100 MiB
- Cumulative read limit per package: 512 MiB
- Evidence list: at most 100 entries
- Shared schema: `hyena.sast.scan-skipped.v1`

There are a few more signals about scope. All of them exist so that the result is not misread as "everything was read".

- `sast-nested-archive-unscanned` (`medium`, `evasion`): an archive inside the package was not opened, so its contents were not read
- `sast-archive-links-not-extracted` (`info`, `context`): link entries that were not created during unpacking
- `sast-scan-time-budget-exceeded` (`info`, `context`): files not read because of the per-package time limit
  (`HYENA_SAST_TIME_BUDGET_SECONDS`, no limit by default; turn it on only where a limit is wanted)

The case where **no file was read at all** is recorded separately with the `sast-scan-empty-scope` signal
(`severity: medium`). "Everything was read and nothing was found" and "not a single file to read could be chosen" are
different states, but they had not been told apart because they share the same lack of signals.

If there are no signals and `SignalBundle.outcome` is `succeeded`, it means all target files were read and **nothing matched our
rules**. It does not mean the package is safe. This is the same principle as the `verdict_hint` item above.
Analysis failure is distinguished as `failed`, and an unsupported ecosystem as `unsupported`.

## How to run

Python 3.12 is required. `hyena-contracts` is not on PyPI and the monorepo is its single source, so
`[tool.uv.sources]` in `pyproject.toml` points to that path. **You must install with `uv`**:
`pip` does not read this setting and cannot find the dependency.

```bash
uv sync
uv run hyena-sast --help
```

Pass it the `PreparedArtifact` JSON produced by the Preparer as input, and give the path where the result should be saved.

```bash
uv run hyena-sast run \
  --input data/runs/prepared.json \
  --output data/runs/sast.json
```

You can export the rule source under fingerprint names (`rule-source`), or put the body into the report as well.

```bash
uv run hyena-sast rule-source --out data/rule-sources
uv run hyena-sast run --input data/runs/prepared.json --output data/runs/sast.json --include-rule-source-data
```

From Python code, you can call the `analyze` function directly.

```python
from pathlib import Path

from hyena_contracts import PreparedArtifact
from hyena_contracts.io import load_model
from hyena_sast.analyzer import analyze

prepared = load_model(Path("data/runs/prepared.json"), PreparedArtifact)
signals = analyze(prepared)
```

## Registry history signal

On the path where the collector reads the registry (live collection), the registry history comes attached to the manifest, and SAST
attaches it as a `registry-history` signal. It is not evidence about the code, so the model does not see it; only the verdict side's
deterministic rule (`REGISTRY_ESTABLISHED_HISTORY_TO_BENIGN`) uses it. That rule applies only when SAST found nothing and
DAST observed nothing either. The path that replays archived samples has no history, so this
signal is absent there too. It is not attached to failed bundles.

## Pipeline integration

In the pipeline, `apps/orchestrator` calls `hyena_sast.analyze`.
SAST reads the local unpacked path made by the Preparer and returns only a `SignalBundle`. DAST bundles the `PreparedArtifact` of the same
`artifact_id` and the SAST result into a `DastInput` and chooses what to run.
The LLM reads the evidence, tier, entry point, and reach path of the SAST and DAST signals together and produces the final verdict.

```text
Preparer ── PreparedArtifact ──▶ SAST
                                   │
                                   └── SignalBundle ──▶ DAST ──▶ LLM
```

The SAST repository manages only analysis code. The shared input and output models are managed by `hyena-contracts`, and job state and
execution order by the pipeline module.
