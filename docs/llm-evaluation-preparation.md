# LLM evaluation and tuning preparation

> This document is the preparation baseline set before evaluation starts. How the evaluation is run is described in the
> [evaluation methodology](evaluation/README.md). Items listed below as out of scope, such as actual DAST
> execution and benign control set collection, are covered there.

## Purpose

The evaluation measures separately what improves and what gets worse when a local LLM re-reads
the evidence collected by SAST and issues a verdict. This document is the preparation baseline before the evaluation starts. It does not cover
actual package collection, downloads, or DAST execution.

## Principles

These principles apply to every LLM evaluation run.

1. **Do not mix the three results.** Store and evaluate separately the SAST-only result, the result the LLM produced without rules, and the
   final result with the confirmed rules added.
2. **Do not look at only one grade.** Where possible, record the per-candidate probabilities the LLM produced so a continuous score can also be
   examined. Example: `malicious probability + half of suspicious probability`. This score does not replace the grade. It is supporting material for
   tuning thresholds.
3. **Do not mix training, tuning, and evaluation data.** Split them so that the same attack group, or very similar variants, never end up
   in different partitions.
4. **Prevent input leakage.** Remove `sample_id`, the ground truth, malware type, dataset category, repository path, and
   source path from the LLM input. Treat package text as untrusted material, and set a boundary so that it is not
   interpreted as prompt instructions.
5. **Do not replace SAST.** Keep the structure in which the LLM re-reviews the candidates SAST has narrowed down.

## Current settings to check

- Keep the system prompt in short English sentences. Do not add a Korean system prompt.
- Use the prompt cache for the repeated fixed prefix. Do not use a setting that turns the cache off.
- Start by measuring 1 to 2 concurrent LLM requests. Raising the number blindly can slow things down.
- Reasoning is off in the default comparison group, to fit the purpose of the evaluation.
- Key-value (JSON) input uses only the fields allowed by the shared contracts, and does not include real file paths, ground truth, or dataset
  identifiers.

## What to check before the evaluation starts

| Item to check | Pass criterion |
|---|---|
| Input validation | If a forbidden identifier, path, or ground truth field is found, stop the evaluation. |
| Result storage | Store the raw verdict, the continuous score, the verdict after rules, and the processing time in separate fields. |
| Time records | Keep the total time, the SAST, LLM, and post-processing times, per-sample times, and the mean and median. |
| Data size | Check that there are enough benign samples, so the false positive rate does not jump in coarse steps. |
| Isolation | Keep real artifacts and results only in the approved private store, and do not put them in Git. |

## Scope of the preparation step

1. Build an evaluation input validation tool using only **already prepared, de-identified SAST evidence**.
2. Test separate storage of the raw verdict, the post-rule verdict, and the times with synthetic fixtures. Keep `raw-results.jsonl` and
   `final-results.jsonl` as different files, and do not put the ground truth in either file.
3. Prepare the actual evaluation batch only in the approved quarantine store. Do not download or run any new data.
4. Write the result report in plain language, and state together the parts that are unstable because the numbers are small and the conclusions that are not
   confirmed.

Actual collection, artifact fetch, actual DAST execution, and decisions on registry/CDN allow lists and retention periods are outside the scope of this
document. Proceed only on a separate, explicit request.
