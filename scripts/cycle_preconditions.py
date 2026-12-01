"""CLI-side glue for the cycle preconditions.

The checks themselves are in ``hyena_dast.preconditions`` so the analysis daemon can
clear the same ones the cycle runner does -- a daemon cannot import a script, and two
code paths asking "may this run start" would drift. What stays here is the one piece
that is genuinely a script concern: running the pre-flight fixture as a subprocess of
this repository's CLI.

Every name the runner and the tests already import is re-exported, so the move is not
visible to callers.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_dast.preconditions import (  # noqa: E402
    REQUIRED_ENVIRONMENT,
    SSH_ENVIRONMENT,
    UNPROVEN_FIELDS,
    Established,
    PreconditionError,
    Preconditions,
    attestation_facts,
    build_profile,
    gather,
    probe_runtime_launch,
    require_collected_artifact_attestation,
    require_environment,
    search_roots,
)

__all__ = [
    "REQUIRED_ENVIRONMENT",
    "SSH_ENVIRONMENT",
    "UNPROVEN_FIELDS",
    "Established",
    "PreconditionError",
    "Preconditions",
    "attestation_facts",
    "build_profile",
    "gather",
    "probe_runtime_launch",
    "require_collected_artifact_attestation",
    "require_environment",
    "run_preflight",
    "search_roots",
]


def run_preflight(
    *,
    work_root: Path,
    report_path: Path,
    vm: str,
    attestation_path: Path | None = None,
    ecosystem: str = "npm",
) -> None:
    """Run the pre-flight fixture and stop the cycle if any channel was silent.

    One ecosystem per call. A cycle that will analyse both has to check both: most of
    DAST failures can be on the PyPI side, and a check that never looked there misses them.
    """

    report_path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        str(REPOSITORY_ROOT / "scripts" / "preflight_dast.py"),
        "--vm",
        vm,
        "--work-root",
        str(work_root),
        "--json",
        str(report_path),
    ]
    if attestation_path is not None:
        # The pre-flight builds its own safety profile. Given the attestation it
        # builds it from the same four machine facts the cycle will use, instead of
        # accepting them because the check is about to run anyway.
        command += ["--attestation", str(attestation_path)]
    command += ["--ecosystem", ecosystem]
    result = subprocess.run(command, cwd=REPOSITORY_ROOT, check=False)
    if result.returncode != 0:
        raise PreconditionError(
            f"The preflight check failed. Starting in this state would produce results with "
            f"that evidence silently missing. Report: {report_path}"
        )
