# Fast local LLM improvement cycle

The goal is to use a fixed set of 4 malicious samples and 4 benign controls, change only one cause at a time, and accept or reject a candidate prompt in roughly one-minute steps. Ground truth is not put into the model input.

## Fixed quality gates

A candidate must pass the gates in this order.

1. Format: JSON parsing 100%, 0 errors, 0 truncated outputs
2. Grounding: 100% of full paths, 100% of package ecosystem/name/version
3. Source text: at least 95% of the model's evidence matches the actual code
4. Verdict: malicious strict recall of at least 75%, benign specificity of at least 75%
5. Confirmation: rerun a candidate that passed every gate twice with the same settings

While an earlier stage is failing, do not adjust the prompt to raise a later stage's score. In particular, do not increase MALICIOUS verdicts by relying on unverified hallucinated evidence.

## Scope of the fixed pilot

The fixed pilot is a small set used only to accept or reject a prompt candidate quickly. Pilot results are not published and are not a measure of
detection performance. For the current version and rules of the verdict policy, see
[`modules/llm/README.md`](../../README.md) and [Verdict policy](../../../../docs/verdict-policy.md).

The evaluation `sample_id` is removed from the model input, so indirect labels such as `benign`/`datadog` are not exposed either. A candidate whose results
expose an indirect leak through `sample_id` is not adopted.

The model does not rewrite code or print paths. The evaluator restores the full path, line number, and source text from the ID the model chose. A conservative static rule that does not see ground truth raises a verdict to `MALICIOUS` only when it confirms a complete automatic-execution behavior chain. Samples whose evidence is not sufficient are not forcibly raised.

After a candidate passes the fixed pilot, the next step is not to adjust the prompt further, but to expand evaluation of the fixed candidate to 40 malicious samples and 40 benign controls and measure the rules' generalization and false positives.

## One iteration

1. Pick the single gate that failed first.
2. Record a measurable hypothesis in one sentence.
3. Make only one kind of change, to the prompt or the output contract.
4. Confirm the targets and output location with a dry run.
5. Run the 8 fixed pilot samples.
6. Check the JSON, CSV, and Markdown comparison tables and the gate verdicts.
7. If it fails, do not adopt the change and form the next hypothesis.
8. If it passes every gate, confirm twice with the same settings and then promote it to the 40+40 evaluation.

## Example run

The default behavior is a dry run.

```powershell
powershell -NoProfile -File modules/llm/evaluation/scripts/run_improvement_cycle.ps1 `
  -ExperimentId evidence-id-01 `
  -Prompt modules/llm/evaluation/prompts/static_analysis_v2.txt `
  -Hypothesis "Replacing free-form citations with evidence_id selection will bring verifiable source-text evidence to at least 95%"
```

To actually run it, add `-Execute` at the end. Each experiment is stored separately in `data/llm/results/cycles/<experiment-id>` and does not overwrite existing results.

A candidate that has passed the gates uses `-SchemaMode v3-evidence-id`, `-InputVariant semantic-candidates`, `-ApplySemanticRules`, and the two policy files `semantic_policy_v4.txt` and `semantic_evidence_tags_v5.txt` together.

## Safety limits

- Do not install, import, test, or build a package, run its lifecycle scripts, or run its sample commands.
- Do not connect to sample URLs, domains, or IPs.
- Bind llama.cpp only to `127.0.0.1`.
- The runner executes only trusted evaluation and validation scripts and the local model server.
- Prompt candidates and result files do not overwrite existing files.
