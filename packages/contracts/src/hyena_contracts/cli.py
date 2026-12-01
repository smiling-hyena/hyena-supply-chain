"""Export stable JSON Schema documents from the Pydantic source models."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from hyena_contracts.dast_details import DastDetailsSnapshot
from hyena_contracts.models import (
    AnalysisReport,
    ArtifactManifest,
    ArtifactReference,
    DastEligibilityDecision,
    DastInput,
    EvaluationCase,
    EvaluationRecord,
    LlmInput,
    PreparedArtifact,
    RegistryEvent,
    SignalBundle,
    SignalEnvelope,
    Verdict,
)

EXPORTS = {
    "analysis-report": AnalysisReport,
    "artifact-manifest": ArtifactManifest,
    "artifact-reference": ArtifactReference,
    "dast-eligibility-decision": DastEligibilityDecision,
    "dast-details-snapshot": DastDetailsSnapshot,
    "dast-input": DastInput,
    "evaluation-case": EvaluationCase,
    "evaluation-record": EvaluationRecord,
    "llm-input": LlmInput,
    "prepared-artifact": PreparedArtifact,
    "registry-event": RegistryEvent,
    "signal-bundle": SignalBundle,
    "signal-envelope": SignalEnvelope,
    "verdict": Verdict,
}


def export_schemas(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    for name, model in EXPORTS.items():
        path = output / f"{name}.schema.json"
        contents = json.dumps(model.model_json_schema(), indent=2, sort_keys=True)
        path.write_text(contents + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    export = subparsers.add_parser("export", help="export all public JSON schemas")
    export.add_argument("--output", type=Path, default=Path("schemas"))
    args = parser.parse_args()
    if args.command == "export":
        export_schemas(args.output)


if __name__ == "__main__":
    main()
