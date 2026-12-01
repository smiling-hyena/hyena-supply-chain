# Evaluation methodology

This page describes how Hyena is evaluated: what is measured, on which samples, and what the numbers can and cannot support. It does not publish benchmark results. Measured figures depend on the model, the sample set and the verdict policy version, so they are kept with the run that produced them and are not repeated here.

## What is evaluated

Hyena is a pipeline: collection, preparation, static analysis (SAST), optional dynamic analysis (DAST) in an isolated sandbox, an LLM re-reading the collected evidence, verdict rules, and reporting. Each stage is evaluated on its own, and the combined result is evaluated as well.

| Stage | What we look at |
|---|---|
| SAST | Which signals fire, their tier and severity, and how many packages end with no signal at all |
| DAST | Which packages were executed, which were skipped and why, which failed and why, and whether the observation was complete |
| LLM | The raw verdict and its probabilities, kept apart from any later correction |
| Verdict rules | The final verdict, which rule fired, and how often a rule changes the raw verdict |
| Pipeline | Wall-clock time per stage, retries, errors, and lost samples |

The raw LLM verdict and the final verdict are always stored and reported separately. A rule that fixes a raw verdict must never be counted as model performance.

## Sample axes

There are three kinds of sample sets, and results from different kinds are never compared with each other.

1. **Labeled malicious samples.** Packages that were confirmed malicious by an outside source. Because the label is known, detection rate and false negatives can be stated.
2. **Benign control sets.** Popular packages chosen from dependency graphs. They measure false positives. A result of zero false positives is not read as "no false positives": the sets are finite and dependency-based, so the resolution is limited and they do not represent the whole ecosystem.
3. **Live registry samples.** Packages pulled from the registry feeds as they are published. They have no ground-truth labels, so only the plumbing (does every stage hand over its result, where does it fail) and the review workload can be stated. For precision, we rely on human review of what the pipeline flagged.

Within the labeled axis, larger sets are supersets of smaller ones. Comparisons across sets are made only on the overlapping packages.

## Rules that keep a measurement honest

- **No label leakage.** `sample_id`, ground truth, malware type, dataset category, repository path and source path are removed from the model input. Package text is treated as material to analyze, never as instructions. A run in which a label reached the model is not used as a performance figure, even if the pipeline finished.
- **No mixing of results.** SAST-only, raw LLM and final verdicts are stored and compared separately.
- **Unmeasured time is not zero.** If a duration was not measured, the report says so.
- **Failures stay visible.** Errors, skipped packages, incomplete observations and invalid runs are reported. A run that is later found to be flawed is marked invalid and its numbers are not used.
- **Dated results.** A result belongs to the code, policy version and sample set it was produced with. A later change does not update an old number; it needs a new measurement.
- **No claim of readiness.** A pipeline that passes results between modules and detects many known samples is not an automatic blocker or allower.

## How a cycle is reported

Every cycle is written up in the same six parts: sample and run conditions, improvements made before the start, verdicts by stage (SAST, DAST, LLM raw verdict, final verdict), time, what still needs improvement and why, and the limits of what the run shows.

## How a rule change is validated

A change to the verdict rules, to a signal, or to the contract between modules changes what the model sees. Before it ships:

1. The stored verdicts of the labeled sets and the benign control sets are recomputed with the new rules, and the movement is counted: which packages changed label, in which direction.
2. Any package that moves from a malicious or suspicious label toward benign is read by a person.
3. Regression tests are added for the behavior that changed.
4. The verdict policy version is bumped (see [verdict policy](../verdict-policy.md)).

Recomputing stored results is cheap, so do it even when a new live run is not possible.

## Human review

On live samples the main quality signal is human review. Reviewers check evidence, record whether a flagged package was a false positive, and keep internal notes. Precision is then stated against those reviews, with the number of confirmed true positives next to it, because a small count makes any rate unstable.

## Related documents

- [Architecture](../architecture.md)
- [Verdict policy](../verdict-policy.md)
- [LLM evaluation and tuning preparation](../llm-evaluation-preparation.md)
- [Dashboard](../../apps/dashboard/README.md)
