"""Recover display context from a verified artifact without executing or reanalyzing it."""

from __future__ import annotations

import argparse
import gzip
import json
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

from hyena_contracts import AnalysisReport, Ecosystem
from hyena_pipeline import LocalArtifactStore
from hyena_preparer import prepare_artifact
from hyena_sast.analyzer import find_package_root
from hyena_sast.code_context import add_code_context

# The shared layout keeps excerpts once on `sast-summary` (`code_contexts`) and points at them
# from each signal (`context_ids`, `context_highlights`); older reports carry them per signal.
_FIELDS = ("code_contexts", "context_ids", "context_highlights", "code_context_unavailable")


def recover_context(report_path: Path, store_root: Path, work_root: Path) -> dict[str, Any]:
    """Preserve every report field except the display attachments being refreshed."""
    opener = gzip.open if report_path.suffix == ".gz" else open
    with opener(report_path, "rb") as source:
        raw = source.read(32_000_001)
    if len(raw) > 32_000_000:
        raise ValueError("report exceeds the 32 MB recovery limit")
    original = json.loads(raw)
    # HTTP exports can carry this derived viewer field outside the report contract.
    report = AnalysisReport.model_validate(
        {k: v for k, v in original.items() if k != "evidence_basis"}
    )
    if report.artifact.artifact_reference is None:
        raise ValueError("report has no verified artifact reference")
    if "data" not in {part.casefold() for part in work_root.resolve().parts}:
        raise ValueError("recovery work directory must be below data/")
    work_root.mkdir(parents=True, exist_ok=True)
    store = LocalArtifactStore(store_root)
    # The preparer verifies SHA-256 and size, refuses unsafe paths, skips links,
    # and applies archive expansion limits. It never runs package code.
    with tempfile.TemporaryDirectory(prefix="report-context-", dir=work_root) as scratch:
        prepared = prepare_artifact(report.artifact, Path(scratch), store=store)
        uri = urlparse(prepared.extracted_root or "")
        if uri.scheme != "file" or uri.netloc not in ("", "localhost"):
            raise ValueError("preparer did not return a local extraction")
        root = Path(url2pathname(uri.path))
        if report.artifact.package.ecosystem is Ecosystem.NPM:
            root = find_package_root(root)
        add_code_context(report.sast_signals.signals, root)
    for raw_signal, signal in zip(
        original["sast_signals"]["signals"], report.sast_signals.signals, strict=True
    ):
        for key in _FIELDS:
            raw_signal["payload"].pop(key, None)
            if key in signal.payload:
                raw_signal["payload"][key] = signal.payload[key]
    AnalysisReport.model_validate({k: v for k, v in original.items() if k != "evidence_basis"})
    return original


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--artifact-store", type=Path, required=True)
    parser.add_argument(
        "--output", type=Path, required=True, help="new .json or .json.gz file; never overwrites"
    )
    parser.add_argument("--work-dir", type=Path, default=Path("data/report-context-work"))
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists; select a new file")
    result = recover_context(args.report, args.artifact_store, args.work_dir)
    encoded = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode()
    if args.output.suffix == ".gz":
        encoded = gzip.compress(encoded)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as destination:
        destination.write(encoded)
    signals = result["sast_signals"]["signals"]
    print(
        json.dumps(
            {
                "signals_with_context": sum(
                    bool(s["payload"].get("context_ids") or s["payload"].get("code_contexts"))
                    for s in signals
                    if s.get("signal_type") != "sast-summary"
                ),
                "unavailable_contexts": sum(
                    len(s["payload"].get("code_context_unavailable", [])) for s in signals
                ),
                "output": str(args.output),
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
