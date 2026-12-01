"""Report the collector cutover state without polling a live registry."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from hyena_contracts.io import dump_model

from hyena_collector.upstream import parse_artifact_manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("status", "normalize-manifest"))
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.command == "normalize-manifest":
        if args.input is None or args.output is None:
            parser.error("normalize-manifest requires --input and --output")
        payload = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            parser.error("Collector manifest input must be a JSON object")
        dump_model(args.output, parse_artifact_manifest(payload))
        return
    print(
        json.dumps(
            {
                "state": "awaiting-upstream-fixes",
                "live_polling": False,
                "required_fixes": [
                    "leased crash recovery",
                    "first npm update after watch boundary",
                    "PyPI raw event identity by serial",
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
