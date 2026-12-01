"""Run the non-executing artifact preparer once."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from hyena_contracts import ArtifactManifest, PreparedArtifact, StageOutcome
from hyena_contracts.io import dump_model, load_model
from hyena_pipeline import LocalArtifactStore

from hyena_preparer.prepare import PreparationError, PreparationLimits, prepare_artifact


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", choices=("run",))
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--extract-root", required=True, type=Path)
    parser.add_argument("--artifact-store", required=True, type=Path)
    args = parser.parse_args()

    artifact = load_model(args.input, ArtifactManifest)
    limits = PreparationLimits(
        max_files=int(os.getenv("HYENA_PREPARE_MAX_FILES", "100000")),
        max_unpacked_bytes=int(
            os.getenv("HYENA_PREPARE_MAX_UNPACKED_BYTES", str(1024 * 1024 * 1024))
        ),
    )
    try:
        result = prepare_artifact(
            artifact,
            args.extract_root,
            store=LocalArtifactStore(args.artifact_store),
            limits=limits,
        )
    except (PreparationError, OSError) as error:
        result = PreparedArtifact(
            artifact=artifact,
            outcome=StageOutcome.FAILED,
            error=str(error),
        )
    dump_model(args.output, result)


if __name__ == "__main__":
    main()
