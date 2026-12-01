# DAST Safety Gate

DAST runs only candidates selected by the structured evidence from SAST. If `ground_truth`, a malware label, a dataset
category, or a sample/repository/source path is present in the payload, candidate selection is refused.

The selection result records the policy version, reason codes, evidence signal IDs, whether manual approval is needed, and the maximum number of
runs. The current policy is `dast-eligibility-v4` (`modules/dast/src/hyena_dast/eligibility.py`).
A package is selected if it has any one of these, and is `SKIPPED` if it has none.

- High/critical severity, a risk tier, an explicit SAST escalation hint, a complete chain
- A signal that it cannot be seen statically (`dependency-only-delivery`)
- A combination of an execution-time signal (install hook, etc.) and a risky-behavior signal (spawn, eval, environment variable read, etc.)
- npm only: a risky behavior alone that the require probe reaches, then an install trigger alone

## Attestation required before execution

- Approved executor and Linux runtime
- gVisor/runsc, Kata, or an approved microVM
- No host Docker socket
- A single artifact read-only mount and restricted mounts
- non-root, capability drop, no-new-privileges, read-only root
- PID/CPU/memory/disk/file/time limits
- Host/cloud metadata endpoint blocked
- No credentials or SSH keys
- External egress blocked, and sinkhole-only DNS/HTTP/HTTPS
- Per-run network and workspace
- Cleanup verification
- Synthetic hardening smoke test passed
- Approved run count not exhausted

If any one is missing, it returns `StageOutcome.BLOCKED` and `safety_gate_failed:<reason>` and does not
call the executor. `BLOCKED`, `SKIPPED`, `FAILED`, and no behavior observed after execution are different things.

`SyntheticExecutor` does not open or execute the artifact in tests. `LocalIsolatedExecutor` is only an adapter for a VM/gVisor runtime
that has already completed attestation, and does not claim to have made a VM safe by itself.

`scripts/isolation/dast_vm_readiness.sh` checks the real VM state and runtime hardening and produces a JSON attestation valid for 5 minutes. A file that is
stale, has a different structure, or is missing a control value is rejected by `DastRuntimeConfig.from_env()`. The human approval of the run count is not a value inside the attestation; it is
combined from the separate `HYENA_DAST_APPROVED_RUN_COUNT` and `HYENA_DAST_MAX_RUNS`.

When `HYENA_POD_ATTESTATION_MODE=auto`, the operational pod inspects the DAST VM read-only on every start
and writes the attestation itself (`hyena_dast.sandbox_attestation`). It writes only values it read from the machine at that moment,
records a required check it could not read as false and does not create the attestation, and goes through the same validator as a hand-written
attestation. A standing policy decision replaces the human approval that would otherwise be given for each machine.

## Verification scope and interpreting results

Distinguish synthetic tests from real-package tests, and record the version of the build used.
Passing a synthetic test alone does not approve real collection or execution.

- Allow only the per-run internal network and block forwarding to external interfaces.
- Do not judge overall success from an executor exit code of 0 and the presence of a result file alone.
  Also check whether each stage (install, module loading, CLI, etc.) completed, and the internal error fields.
- If the build differs from the source, it is not recorded as verification of the latest source.
- If packet parsing is incomplete, mark it `partial`. Do not turn 0 IP packets into "no communication".
  State separately the evidence obtained from the internal mock server and the gVisor execution records.
- After execution, check for residue of containers, networks, rules, and temporary work folders.

These are criteria for reading results. They do not mean that every checker already judges them automatically.
Raw packets, execution records, synthetic artifacts, and local operation logs are kept only in `data/`.
