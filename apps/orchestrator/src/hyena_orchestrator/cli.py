from __future__ import annotations

import argparse
from pathlib import Path

from hyena_contracts import ArtifactManifest
from hyena_contracts.io import dump_model, load_model
from hyena_pipeline import LocalArtifactStore

from hyena_orchestrator import analyze_artifact


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Hyena analysis for one local artifact")
    parser.add_argument("run", choices=("run",))
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--prepared-root", required=True, type=Path)
    parser.add_argument("--artifact-store", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = analyze_artifact(
        load_model(args.manifest, ArtifactManifest),
        args.prepared_root,
        artifact_store=LocalArtifactStore(args.artifact_store),
    )
    dump_model(args.output, report)


if __name__ == "__main__":
    main()
