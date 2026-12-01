"""CLI over ``hyena_dast.vm_readiness``: validate a sanitized VM readiness attestation.

The checks themselves moved into the module so the analysis daemon can run them too --
a daemon cannot import a script, and the cycle runner and the daemon must not answer
"is this machine the attested one" with two different code paths. This file stays as the
command operators and the provisioning docs already call, and re-exports the names the
existing tests and callers import.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_dast.vm_readiness import (  # noqa: E402
    ANALYSIS_ENVIRONMENT,
    ANALYSIS_REQUIRED_TRUE,
    REQUIRED_MOUNT_OPTIONS,
    SANDBOX_ENVIRONMENT,
    SANDBOX_REQUIRED_TRUE,
    ReadinessError,
    load_readiness,
    validate_readiness,
)

__all__ = [
    "ANALYSIS_ENVIRONMENT",
    "ANALYSIS_REQUIRED_TRUE",
    "REQUIRED_MOUNT_OPTIONS",
    "SANDBOX_ENVIRONMENT",
    "SANDBOX_REQUIRED_TRUE",
    "ReadinessError",
    "load_readiness",
    "main",
    "validate_readiness",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attestation", type=Path)
    args = parser.parse_args(argv)
    payload = load_readiness(args.attestation)
    # The two profiles authorize different things, so they must not report the same
    # status: one machine may only see synthetic fixtures, the other executes collected
    # packages under gVisor.
    status = (
        "ready-for-collected-artifacts"
        if payload.get("environment") == SANDBOX_ENVIRONMENT
        else "ready-for-synthetic-only"
    )
    print(json.dumps({"status": status}, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, json.JSONDecodeError, ReadinessError) as error:
        print(json.dumps({"reason": str(error), "status": "blocked"}), flush=True)
        raise SystemExit(2) from error
