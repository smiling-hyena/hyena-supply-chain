#!/usr/bin/env python3
"""Build an eight-sample static-only pilot input and separate ground truth."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

MALICIOUS_IDS = (
    "datadog_npm_001",
    "datadog_npm_016",
    "datadog_pypi_021",
    "datadog_pypi_036",
)
BENIGN_IDS = (
    "benign_npm_001",
    "benign_npm_002",
    "benign_pypi_001",
    "benign_pypi_002",
)
FORBIDDEN_INPUT_KEYS = {
    "ground_truth",
    "malware_type",
    "dataset_category",
    "repository_path",
    "source_path",
    "source_tree_sha256",
    "registry_archive_url",
}


def read_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    if path.exists():
        raise FileExistsError(f"refusing to overwrite: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output-input", type=Path, required=True)
    parser.add_argument("--output-truth", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    malicious_dir = root / "datasets" / "prepared" / "chat-samples-v1"
    benign_rows = {
        row["sample_id"]: row
        for row in read_jsonl(root / "datasets" / "prepared" / "benign-inputs-v1.jsonl")
    }
    inputs: list[dict] = []
    truth: list[dict] = []
    for sample_id in MALICIOUS_IDS:
        record = json.loads((malicious_dir / f"{sample_id}.json").read_text(encoding="utf-8"))
        inputs.append(record)
        truth.append(
            {
                "sample_id": sample_id,
                "ground_truth": "MALICIOUS",
                "ecosystem": record["ecosystem"],
                "package_name": record["package_name"],
                "version": record.get("version"),
                "source_group": "datadog_malicious",
            }
        )
    for sample_id in BENIGN_IDS:
        record = benign_rows[sample_id]
        inputs.append(record)
        truth.append(
            {
                "sample_id": sample_id,
                "ground_truth": "BENIGN",
                "ecosystem": record["ecosystem"],
                "package_name": record["package_name"],
                "version": record.get("version"),
                "source_group": "public_registry_reference_candidate",
            }
        )
    if len(inputs) != 8 or len({row["sample_id"] for row in inputs}) != 8:
        raise ValueError("pilot must contain eight unique samples")
    for row in inputs:
        leaked = FORBIDDEN_INPUT_KEYS.intersection(row)
        if leaked:
            raise ValueError(f"ground-truth leakage in {row['sample_id']}: {sorted(leaked)}")
    write_jsonl(args.output_input, inputs)
    write_jsonl(args.output_truth, truth)
    print(
        json.dumps(
            {
                "inputs": len(inputs),
                "malicious": len(MALICIOUS_IDS),
                "benign": len(BENIGN_IDS),
                "ground_truth_leakage": False,
                "output_input": str(args.output_input),
                "output_truth": str(args.output_truth),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
