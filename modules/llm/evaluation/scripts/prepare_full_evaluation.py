#!/usr/bin/env python3
"""Validate and assemble the fixed 40 malicious + 40 benign evaluation corpus.

All inputs are already-prepared JSON text. This script never imports, installs,
executes, or interprets collected package code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

FORBIDDEN_MODEL_FIELDS = {
    "sample_id",
    "ground_truth",
    "malware_type",
    "dataset_category",
    "repository_path",
    "source_path",
}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]


def jsonl_bytes(rows: list[dict[str, Any]]) -> bytes:
    return b"".join(
        (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        for row in rows
    )


def nested_forbidden_keys(value: Any, path: str = "$") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            location = f"{path}.{key}"
            if key in FORBIDDEN_MODEL_FIELDS:
                found.append(location)
            found.extend(nested_forbidden_keys(child, location))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(nested_forbidden_keys(child, f"{path}[{index}]"))
    return found


def visible_record(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != "sample_id"}


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def ensure_new(paths: list[Path]) -> None:
    existing = [str(path) for path in paths if path.exists()]
    if existing:
        raise FileExistsError(f"refusing to overwrite: {existing}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--malicious-directory", type=Path, required=True)
    parser.add_argument("--malicious-truth", type=Path, required=True)
    parser.add_argument("--malicious-manifest", type=Path, required=True)
    parser.add_argument("--benign-inputs", type=Path, required=True)
    parser.add_argument("--benign-truth", type=Path, required=True)
    parser.add_argument("--output-malicious-inputs", type=Path, required=True)
    parser.add_argument("--output-inputs", type=Path, required=True)
    parser.add_argument("--output-truth", type=Path, required=True)
    parser.add_argument("--output-validation", type=Path, required=True)
    args = parser.parse_args()

    outputs = [
        args.output_malicious_inputs,
        args.output_inputs,
        args.output_truth,
        args.output_validation,
    ]
    ensure_new(outputs)

    manifest = json.loads(args.malicious_manifest.read_text(encoding="utf-8-sig"))
    sample_files = sorted(args.malicious_directory.glob("datadog_*.json"))
    malicious = [json.loads(path.read_text(encoding="utf-8-sig")) for path in sample_files]
    malicious_original_bytes = b"".join(path.read_bytes() for path in sample_files)
    expected_malicious_sha = manifest["input_sha256"]
    actual_malicious_sha = sha256(malicious_original_bytes)
    if actual_malicious_sha != expected_malicious_sha:
        raise ValueError(
            "individual malicious records do not reconstruct the approved input: "
            f"expected {expected_malicious_sha}, got {actual_malicious_sha}"
        )

    benign = read_jsonl(args.benign_inputs)
    malicious_truth = read_jsonl(args.malicious_truth)
    benign_truth = read_jsonl(args.benign_truth)
    groups = {
        "malicious_inputs": malicious,
        "malicious_truth": malicious_truth,
        "benign_inputs": benign,
        "benign_truth": benign_truth,
    }
    for name, rows in groups.items():
        if len(rows) != 40:
            raise ValueError(f"{name}: expected 40 rows, got {len(rows)}")
        ids = [row.get("sample_id") for row in rows]
        if len(set(ids)) != 40 or None in ids:
            raise ValueError(f"{name}: sample_id values are missing or duplicated")

    malicious_by_id = {row["sample_id"]: row for row in malicious}
    benign_by_id = {row["sample_id"]: row for row in benign}
    malicious_truth_by_id = {row["sample_id"]: row for row in malicious_truth}
    benign_truth_by_id = {row["sample_id"]: row for row in benign_truth}
    if set(malicious_by_id) != set(malicious_truth_by_id):
        raise ValueError("malicious input and ground-truth sample IDs do not match")
    if set(benign_by_id) != set(benign_truth_by_id):
        raise ValueError("benign input and ground-truth sample IDs do not match")
    overlap = sorted(set(malicious_by_id).intersection(benign_by_id))
    if overlap:
        raise ValueError(f"malicious and benign sample IDs overlap: {overlap}")

    combined_inputs = malicious + benign
    combined_truth: list[dict[str, Any]] = []
    for record in malicious:
        truth = malicious_truth_by_id[record["sample_id"]]
        if str(truth.get("ground_truth", "")).upper() != "MALICIOUS":
            raise ValueError(f"unexpected malicious truth: {record['sample_id']}")
        combined_truth.append(
            {
                "sample_id": record["sample_id"],
                "ground_truth": "MALICIOUS",
                "ecosystem": record["ecosystem"],
                "package_name": record["package_name"],
                "version": record.get("version"),
                "source_group": "datadog_malicious",
                "malware_type": truth.get("malware_type"),
                "dataset_category": truth.get("dataset_category"),
            }
        )
    for record in benign:
        truth = benign_truth_by_id[record["sample_id"]]
        if str(truth.get("ground_truth", "")).upper() != "BENIGN":
            raise ValueError(f"unexpected benign truth: {record['sample_id']}")
        for field in ("ecosystem", "package_name", "version"):
            expected = truth.get(field)
            if expected is not None and expected != record.get(field):
                raise ValueError(f"benign identity mismatch for {record['sample_id']}: {field}")
        combined_truth.append(
            {
                "sample_id": record["sample_id"],
                "ground_truth": "BENIGN",
                "ecosystem": record["ecosystem"],
                "package_name": record["package_name"],
                "version": record.get("version"),
                "source_group": truth.get("source_group", "public_registry_reference_candidate"),
            }
        )

    visible_leaks: dict[str, list[str]] = {}
    for record in combined_inputs:
        locations = nested_forbidden_keys(visible_record(record))
        if locations:
            visible_leaks[record["sample_id"]] = locations
    if visible_leaks:
        raise ValueError(f"forbidden fields visible to model: {visible_leaks}")

    input_distribution = Counter(row["ecosystem"] for row in combined_inputs)
    label_ecosystem_distribution = Counter(
        (truth["ground_truth"], truth["ecosystem"]) for truth in combined_truth
    )
    if input_distribution != Counter({"npm": 40, "pypi": 40}):
        raise ValueError(f"unexpected ecosystem distribution: {dict(input_distribution)}")
    expected_label_distribution = Counter(
        {
            ("MALICIOUS", "npm"): 20,
            ("MALICIOUS", "pypi"): 20,
            ("BENIGN", "npm"): 20,
            ("BENIGN", "pypi"): 20,
        }
    )
    if label_ecosystem_distribution != expected_label_distribution:
        raise ValueError(
            f"unexpected label/ecosystem distribution: {dict(label_ecosystem_distribution)}"
        )

    malicious_bytes = malicious_original_bytes
    combined_input_bytes = jsonl_bytes(combined_inputs)
    combined_truth_bytes = jsonl_bytes(combined_truth)
    report = {
        "schema_version": "1.0",
        "static_only": True,
        "package_code_executed": False,
        "counts": {
            "total": len(combined_inputs),
            "malicious": len(malicious),
            "benign": len(benign),
        },
        "ecosystems": dict(sorted(input_distribution.items())),
        "label_ecosystems": {
            f"{label.lower()}_{ecosystem}": count
            for (label, ecosystem), count in sorted(label_ecosystem_distribution.items())
        },
        "sample_id_duplicates": [],
        "input_truth_id_sets_match": True,
        "model_visible_forbidden_fields": [],
        "sample_id_removed_by_runner": True,
        "hashes": {
            "malicious_inputs_sha256": sha256(malicious_bytes),
            "benign_inputs_sha256": sha256(args.benign_inputs.read_bytes()),
            "malicious_truth_sha256": sha256(args.malicious_truth.read_bytes()),
            "benign_truth_sha256": sha256(args.benign_truth.read_bytes()),
            "combined_inputs_sha256": sha256(combined_input_bytes),
            "combined_truth_sha256": sha256(combined_truth_bytes),
        },
    }

    for path in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
    args.output_malicious_inputs.write_bytes(malicious_bytes)
    args.output_inputs.write_bytes(combined_input_bytes)
    args.output_truth.write_bytes(combined_truth_bytes)
    args.output_validation.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
