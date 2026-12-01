# LLM evaluation

A tool to evaluate, reproducibly, the static package analysis quality of a local model. The model server uses
only llama.cpp on loopback. The pipeline verdict path (`hyena_llm`) and the repository-wide evaluation cycle
tool (`scripts/run_cycle.py`) are separate from this tool.

- `scripts/`: data preparation, model calls, validation, and improvement cycle tools
- `prompts/`: trusted prompts and verdict policies with fixed versions
- `config/`: model provenance and quality gate settings (no secrets)
- `docs/`: documents on setup, safety, chat, datasets, and the improvement cycle

Models, llama.cpp, API keys, package samples, and prepared inputs and results are not put in the repository, and by default are kept under
the repository's `data/llm/`. If you need to use another location, set `HYENA_LLM_DATA_DIR`.
Before starting, read the [safety policy](docs/safety.md) and the [setup document](docs/setup.md).

## 40+40 fixed candidate evaluation

Before combining the 40 already-prepared individual malicious JSON files and the 40 benign JSONL entries, `prepare_full_evaluation.py` verifies
the approved manifest hash, the sample ID correspondence, the npm/PyPI distribution, and the fields forbidden from model visibility. The existing 8-file pilot default of
`build_evidence_id_dataset.py` is kept, and the full evaluation
explicitly passes `--expected-count 80`.

The model's raw verdict is stored first in `raw-results.jsonl`, and the result of applying the fixed semantic rules is stored separately in
`results.jsonl`. `report_full_evaluation.py` does not merge the two results; it generates the overall
metrics JSON, a per-sample CSV, a Markdown comparison report, and the rule application evidence and error list. All
run inputs and results go under a new `data/llm/results/cycles/<experiment-id>/` and existing files are not
overwritten.

`build_chain_candidate_dataset.py` builds an experimental `chain-candidates` input that links, from tagged evidence, only the literal script paths of npm lifecycle and
the static Python imports of PyPI hooks. The linking uses neither ground truth nor string similarity, and `analyze_chain_observability.py` separately measures, against the existing input,
tag preservation rate, complete chain visibility, truncation, and hard-negative context. This input variant is a post-hoc tuning experiment made after seeing the existing
80 results, so it is not reported as independent generalization performance.

## Large-scale diagnosis and ablation

- `diagnose_verdict_collapse.py`: reads existing inputs/truth/raw/final JSONL and classifies, into JSON and CSV, no-evidence cases, benign APIs,
  incomplete chains, truncation, and confidence/verdict contradictions.
- `build_evaluation_manifest.py`: separates the roles of diagnostic, tuning/dev, fixed pilot, sealed holdout, and
  final-validation, and records the SHA-256 of the inputs, truth, and sample IDs. It fails if sample IDs of different roles
  overlap, and the holdout requires `--seal-holdout`.
- `compare_ablations.py`: compares the metrics JSON of independent experiments and records the benign false positive rate, malicious strict and relaxed
  recall, and the JSON parsing and evidence grounding gates in CSV, JSON, and Markdown.

Samples that were already used during development are used only in the `diagnostic` role. Without a newly sealed holdout, the final generalization
performance run is blocked, and no arbitrary data is downloaded. The result tools do not overwrite existing files
and create all outputs under `data/llm/results/cycles/<experiment-id>`.

## Operating-point evaluation and interpretation

`run_eval.py` separates the fixed English instruction from the per-package evidence and sends them in an order that allows reuse of the repeated instruction. To servers that support it,
it requests an internal likelihood per label, and only results where all three candidates were confirmed are used in a separate
ranking evaluation. `evaluate_results.py` rejects duplicated, missing, or extra result IDs and scores outside 0 to 1,
and computes these:

- The rate at which benign packages were wrongly judged malicious
- The rate of malicious packages found when the false positive allowance is limited to 0.1%
- Overall ranking discrimination and the precision–detection rate relationship of malicious verdicts
- The number of benign samples and the actual number of allowed false positives
- Confidence intervals from seed-fixed repeated resampling

If there are fewer than 1,000 benign samples, a single false positive can already exceed 0.1%. Do not look only at the overall result;
compute npm and PyPI separately, and treat numbers from outside material only as reference values, not as Hyena measurements. In an environment where the model, tokenizer, and chat template are not prepared,
make no claim of improved accuracy or processing time.

## Comparison of signals A–E on the existing 100 samples

`run_signal_ablation.py` reads only the existing `LlmInput` JSON, not the package source. Before running, it checks that the
ground truth manifest has 40 malicious npm, 10 benign npm, 40 malicious PyPI, and 10 benign PyPI, and
stops the model requests if any ground truth or data source field appears anywhere in the nested structure.

- A: Unabbreviated input and an English instruction in a single message
- B: Unabbreviated input and a separated, fixed English instruction
- C: Input with repeated keys and paths reduced
- D: Same as C, using the server's memory instruction reuse
- E: Same as D, plus a request for the internal likelihood of the three verdict candidates

Each run uses a new `data/llm/results/cycles/<experiment-id>/` and does not overwrite existing results.
If a Windows security product blocks reading the structured input, do not turn off Defender or add an exception. If any sample ID is missing, the 100-sample comparison is stopped and is not
replaced with arbitrary files. Use `--resume`, in the same settings and result folder, only when the model server stopped partway,
and resuming is also refused if the existing sample IDs and settings do not match.

### Result separation and an easy-to-read summary

Besides the compatibility `results.jsonl`, `run_signal_ablation.py` writes two more files to the same new experiment folder:

- `raw-results.jsonl`: the model's original verdict before rule application and the model processing time
- `final-results.jsonl`: the verdict after the verified rules are applied, the application evidence, the rule processing time, and the total time

Ground truth is not put in these two result files. Ground truth is kept only in the evaluation manifest and is combined in memory only when the report is built. The raw verdict and the post-processed result therefore
cannot be mixed into a single published performance figure.

`report_signal_ablation.py` reads only the already-built structured results and the evaluation manifest and writes a plain-language Korean
Markdown summary. It shows malicious detection and benign false positives for the raw verdict and after rule application side by side, and
also keeps the sum, average, and median of model time, rule time, and total time. It does not open or
execute real packages. If SAST time is available, pass a separate JSONL containing only `sample_id` and `sast_elapsed_seconds` with
`--stage-timings`. Do not put ground truth, package paths, or source text in this timing file either.
