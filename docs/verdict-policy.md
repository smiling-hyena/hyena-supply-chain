# Verdict policy

The final verdict is not the raw output of the model. A set of deterministic rules reads the model's raw verdict together with the signals from static and dynamic analysis, and produces the final verdict. The rules and their version are stored with every report.

## Versioning

The policy has a version string of the form `hyena-verdict-consistency-vNN`. The version is bumped whenever a rule, a threshold, or an input signal changes in a way that can move a verdict. Reports keep the version they were produced with, so an old report stays explainable after the rules change.

## What the rules do

- **Keep the raw verdict.** The model's verdict and probabilities are stored unchanged next to the final verdict.
- **Confirm from observed behavior.** Rules that cite observed behavior (for example a shell spawned from an install step that then contacts the network, a credential read followed by a transfer, a self-propagation sequence) can raise a verdict. Each such rule records which observation it used.
- **Block unsafe benign confirmation.** A benign verdict is not confirmed when the signals point the other way, or when evidence is missing because the observation was incomplete.
- **Stay reproducible.** A band around the thresholds keeps repeated runs on the same input from flipping between neighboring labels.
- **Separate raw and corrected.** Every correction records that it happened, and the evaluation reports raw and final results separately.

## How a change is made

Every change follows the validation steps in the [evaluation methodology](evaluation/README.md): stored sets are recomputed, label moves toward benign are reviewed by a person, and regression tests are added. The tests for each rule live in `tests/llm/`, and the rules themselves are in `modules/llm/src/hyena_llm/semantic.py`.

## Limits

The policy reduces noise and makes verdicts explainable. It does not replace review. Rules are written against shapes of behavior seen so far, and a package that behaves differently can pass them.
