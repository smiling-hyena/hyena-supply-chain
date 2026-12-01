"""Attest the sandbox VM from the machine itself and write the attestation file.

The analysis Pod runs this before its pre-flight whenever it starts in automatic
attestation mode (``HYENA_POD_ATTESTATION_MODE=auto``), so a sandbox VM that was
replaced is attested without a person. See ``hyena_dast.sandbox_attestation`` for what
is read, what is refused, and why the approval is the operator's standing decision.

    uv run python scripts/attest_dast_vm.py --vm hyena-dast --json /run/hyena/attestation.json

Exit 0 with the file written, 1 when the machine fails a check (nothing is written).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
for package in ("contracts",):
    sys.path.insert(0, str(REPOSITORY_ROOT / "packages" / package / "src"))
sys.path.insert(0, str(REPOSITORY_ROOT / "modules" / "dast" / "src"))

from hyena_dast.sandbox_attestation import (  # noqa: E402
    SandboxAttestationError,
    attest_sandbox,
)
from hyena_dast.vm_readiness import ReadinessError  # noqa: E402
from hyena_dast.vm_transport import transport_from_env  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", required=True, help="the sandbox VM name the transport resolves")
    parser.add_argument("--json", type=Path, required=True, help="where to write the attestation")
    parser.add_argument(
        "--no-open-volume",
        action="store_true",
        help="refuse instead of opening a closed quarantine volume",
    )
    args = parser.parse_args(argv)

    try:
        result = attest_sandbox(transport_from_env(args.vm), open_volume=not args.no_open_volume)
    except (SandboxAttestationError, ReadinessError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        return 1

    args.json.parent.mkdir(parents=True, exist_ok=True)
    scratch = args.json.with_name(f".{args.json.name}.tmp")
    scratch.write_text(json.dumps(result.payload, indent=2) + "\n", encoding="utf-8")
    os.replace(scratch, args.json)
    opened = "opened the quarantine volume, " if result.opened_volume else ""
    print(f"[OK] attested {result.payload['machine']}: {opened}wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
