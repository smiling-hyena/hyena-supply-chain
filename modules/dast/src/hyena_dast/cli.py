from __future__ import annotations

import argparse
from pathlib import Path

from hyena_contracts import DastInput
from hyena_contracts.io import dump_model, load_model

from hyena_dast.analyzer import analyze


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the non-executing DAST stub once")
    parser.add_argument("run", choices=("run",))
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    dump_model(args.output, analyze(load_model(args.input, DastInput)))


if __name__ == "__main__":
    main()
