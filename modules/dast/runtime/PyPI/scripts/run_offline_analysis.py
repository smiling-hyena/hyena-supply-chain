#!/usr/bin/env python3
"""Standalone remote entrypoint for a pre-staged, offline PyPI DAST run.

Runs ``analyze_package(local_artifact=..., offline=True)`` against an artifact that is
already sitting on this machine's disk and writes the resulting ``AnalysisReport`` as
JSON to ``--out``. This is the PyPI analogue of ``npm/run.sh``: something a Windows-side
orchestrator (which cannot run Docker/gVisor itself) execs *inside* the isolated Linux
DAST VM over ``multipass exec``, after transferring the artifact in and before copying
the report back out.

Deliberately depends on nothing outside this ``PyPI/`` checkout -- no ``hyena_contracts``,
no network. Only needs whatever ``PyPI/requirements.txt`` needs (pydantic, packaging, ...),
already installed in the VM's existing runtime venv.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
_RUNTIME_ROOT = _SCRIPT_DIR.parents[1]  # .../<deployment-root>, sibling of PyPI/
sys.path.insert(0, str(_RUNTIME_ROOT))

from PyPI.backend.app.package import analyze_package  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, help="path to the already-staged package artifact")
    parser.add_argument("package_name")
    parser.add_argument("--version", default=None)
    parser.add_argument("--network", default="sinkhole", choices=["disabled", "restricted", "full", "sinkhole"])
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--out", type=Path, required=True, help="where to write the AnalysisReport JSON")
    args = parser.parse_args()

    report = analyze_package(
        package=args.package_name,
        version=args.version,
        local_artifact=args.artifact,
        network=args.network,
        timeout=args.timeout,
        offline=True,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report.model_dump_json(), encoding="utf-8")
    print(f"[+] done: {args.out}")


if __name__ == "__main__":
    main()
