#!/usr/bin/env python3
"""Prepare per-sample chat records directly from approved extractions.

Only the trusted local static-preparation helper is imported. Extracted npm
and PyPI package modules are never imported, executed, installed, or compiled.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from prepare_datadog_dataset import prepare_record


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare isolated static chat records.")
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--extraction-manifest", type=Path, required=True)
    parser.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args()
    if args.output_directory.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output_directory}")

    candidate_document = json.loads(args.candidates.read_text(encoding="utf-8-sig"))
    extraction_document = json.loads(args.extraction_manifest.read_text(encoding="utf-8-sig"))
    candidates = candidate_document["candidates"]
    extractions = {item["sample_id"]: item for item in extraction_document["samples"]}
    if len(candidates) != 40 or len(extractions) != 40:
        raise ValueError("expected 40 approved candidates and extractions")

    args.output_directory.mkdir(parents=True)
    index_samples = []
    for candidate in candidates:
        sample_id = candidate["sample_id"]
        extraction = extractions.get(sample_id)
        if not extraction or not extraction.get("extracted"):
            raise ValueError(f"missing approved extraction: {sample_id}")
        root = Path(extraction["destination"]).resolve(strict=True)
        record, metadata = prepare_record(
            candidate,
            root,
            max_file_bytes=262144,
            max_files=200,
            max_characters=24000,
            max_characters_per_file=6000,
        )
        available = bool(record["files"])
        if available:
            output = args.output_directory / f"{sample_id}.json"
            with output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
        index_samples.append(
            {
                "sample_id": sample_id,
                "ecosystem": record.get("ecosystem"),
                "package_name": record.get("package_name"),
                "version": record.get("version"),
                "evidence_files": len(record.get("files") or []),
                "evidence_characters": metadata["evidence_characters"],
                "read_errors": metadata["read_errors"],
                "available": available,
                "unavailable_reason": None
                if available
                else "operating_system_denied_all_static_evidence_reads",
            }
        )

    index = {
        "schema_version": "1.0",
        "analysis_mode": "STATIC_ONLY",
        "sample_count": len(index_samples),
        "samples": index_samples,
    }
    with (args.output_directory / "index.json").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(index, ensure_ascii=False, indent=2) + "\n")
    print(
        json.dumps(
            {
                "samples": len(index_samples),
                "total_evidence_files": sum(item["evidence_files"] for item in index_samples),
                "total_read_errors": sum(item["read_errors"] for item in index_samples),
                "unavailable_samples": sum(1 for item in index_samples if not item["available"]),
                "output_directory": str(args.output_directory),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
