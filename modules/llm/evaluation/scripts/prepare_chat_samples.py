#!/usr/bin/env python3
"""Split prepared static evidence into per-sample chat files.

The source is parsed as JSON text only. Package content is never imported,
executed, installed, compiled, or interpreted as code.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

FORBIDDEN_MODEL_FIELDS = {
    "ground_truth",
    "malware_type",
    "dataset_category",
    "repository_path",
    "source_path",
    "source_tree_sha256",
}


def read_text_with_retry(path: Path, attempts: int = 3) -> str:
    last_error: OSError | None = None
    for attempt in range(attempts):
        try:
            with path.open("r", encoding="utf-8") as stream:
                return stream.read()
        except OSError as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(0.5)
    assert last_error is not None
    raise last_error


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare per-sample static chat records.")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args()
    if args.output_directory.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output_directory}")

    records = []
    for line_number, line in enumerate(read_text_with_retry(args.input).splitlines(), 1):
        if not line.strip():
            continue
        item = json.loads(line)
        if not isinstance(item, dict) or not isinstance(item.get("sample_id"), str):
            raise ValueError(f"invalid input record at line {line_number}")
        leaked = FORBIDDEN_MODEL_FIELDS.intersection(item)
        if leaked:
            raise ValueError(
                f"model-visible metadata leakage at line {line_number}: {sorted(leaked)}"
            )
        if item.get("analysis_mode") != "STATIC_ONLY":
            raise ValueError(f"non-static input at line {line_number}")
        records.append(item)
    if len(records) != 40 or len({item["sample_id"] for item in records}) != 40:
        raise ValueError("expected 40 unique static records")

    args.output_directory.mkdir(parents=True)
    index_samples = []
    for item in records:
        sample_id = item["sample_id"]
        output = args.output_directory / f"{sample_id}.json"
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(item, ensure_ascii=False) + "\n")
        index_samples.append(
            {
                "sample_id": sample_id,
                "ecosystem": item.get("ecosystem"),
                "package_name": item.get("package_name"),
                "version": item.get("version"),
                "evidence_files": len(item.get("files") or []),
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
                "samples": len(records),
                "output_directory": str(args.output_directory),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
