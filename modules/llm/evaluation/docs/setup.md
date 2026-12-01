# Static package evaluation setup

Tooling root: `modules/llm/evaluation`

Untracked runtime and evaluation data root: `data/llm`

This environment is designed for reproducible, static-only evaluation of npm and
PyPI packages. Read `safety.md` before handling any real sample.

## Directory roles

- `modules/llm/evaluation/prompts`: versioned analysis prompts
- `modules/llm/evaluation/scripts`: trusted evaluation tools
- `data/llm/models`: trusted GGUF model files
- `data/llm/datasets/synthetic-safe-test`: harmless fixtures
- `data/llm/datasets/archives`: untrusted archives; do not open manually
- `data/llm/datasets/extracted`: validated untrusted content
- `data/llm/datasets/prepared`: JSONL text provided to the model
- `data/llm/results`: raw model responses and parsed results
- `data/llm/logs`: environment and execution metadata

## Python

Use the project interpreter directly; activation is optional:

```powershell
uv run python --version
```

No third-party runtime dependency is required for the supplied analysis tools.

## Read-only environment check

```powershell
pwsh -File modules/llm/evaluation/scripts/check_environment.ps1
```

## Prepare harmless fixtures

```powershell
uv run python modules/llm/evaluation/scripts/prepare_dataset.py --source data/llm/datasets/synthetic-safe-test --output data/llm/datasets/prepared/synthetic-inputs.jsonl --metadata-output data/llm/datasets/prepared/synthetic-metadata.jsonl
```

The command reads files as data. It does not import or execute them.

## Start llama.cpp locally

Run from an ordinary PowerShell window. The helper fixes the server to loopback,
requires an API key, disables the Web UI, and uses the ChatML template:

```powershell
pwsh -File modules/llm/evaluation/scripts/start_llama.ps1
```

Equivalent full command:

```powershell
data/llm/runtime/llama.cpp/llama-server.exe --model data/llm/models/cybersec-assistant-3b-Q8_0.gguf --chat-template chatml --host 127.0.0.1 --port 8080 --ctx-size 16384 --temp 0 --seed 42 --parallel 1 --n-gpu-layers 99 --api-key-file data/llm/runtime/llama-api-key.txt --cors-origins localhost --no-webui
```

The current helper first checks in `--help` that the llama.cpp it will run actually provides `-cram`, and then
adds `-cram 2048`. On a build that does not support it, it stops instead of continuing without the cache limit.
The request order is kept so that only the fixed English instruction is subject to reuse of repeated computation, and per-package evidence is not
stored in a persistent disk cache.

Stop a foreground server with `Ctrl+C`. If it was started in the background during
verification, use:

```powershell
pwsh -File modules/llm/evaluation/scripts/stop_llama.ps1
```

Never bind the server to `0.0.0.0`.

## Run the harmless evaluation

```powershell
uv run python modules/llm/evaluation/scripts/run_eval.py --input data/llm/datasets/prepared/synthetic-inputs.jsonl --output data/llm/results/synthetic-results.jsonl
```

## DataDog boundary

Metadata and 40 encrypted archives were downloaded from the official repository at
commit `255ee43f6573015c2925e80328d703ef21f26a29`. The final selection is:

- npm: 15 malicious-intent and 5 compromised samples
- PyPI: 15 malicious-intent and 5 compromised samples

All 40 active archives have a recorded SHA-256, match their Git blob IDs, and passed
the configured central-directory safety checks. Two oversized-entry-count candidates
were rejected and isolated under `data/llm/datasets/archives/datadog/rejected`.

At the time of this selection no DataDog archive had been extracted. Do not extract
one for these evaluation tools without separate approval. The authoritative files are:

- `data/llm/datasets/datadog-metadata/candidates-final.json`
- `data/llm/datasets/datadog-metadata/archive-validation-v2.json`
