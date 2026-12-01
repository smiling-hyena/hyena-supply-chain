#!/usr/bin/env python3
"""Select reproducible DataDog archive candidates from Git metadata only.

This script never downloads, opens, imports, or extracts an archive. It reads a
Git ls-tree listing and official manifest JSON files as plain data.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path


def decode_package_name(ecosystem: str, path_name: str) -> str:
    if ecosystem == "npm" and path_name.startswith("@"):
        separator = path_name.find("@", 1)
        if separator > 1:
            return path_name[:separator] + "/" + path_name[separator + 1 :]
    return path_name


def parse_tree(path: Path) -> list[dict]:
    records = []
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            line = line.rstrip("\n")
            if "\t" not in line:
                continue
            header, repository_path = line.split("\t", 1)
            header_parts = header.split()
            if len(header_parts) != 3 or header_parts[1] != "blob":
                continue
            parts = repository_path.split("/")
            if len(parts) < 5 or parts[0] != "samples" or parts[1] not in {"npm", "pypi"}:
                continue
            ecosystem, category = parts[1], parts[2]
            if category not in {
                "malicious_intent",
                "compromised_lib",
            } or not repository_path.endswith(".zip"):
                continue
            archive_name = parts[-1]
            package_path_name = parts[3]
            middle = parts[4:-1]
            version = middle[-1] if middle else None
            records.append(
                {
                    "ecosystem": ecosystem,
                    "dataset_category": category,
                    "package_name": decode_package_name(ecosystem, package_path_name),
                    "path_package_name": package_path_name,
                    "version": version,
                    "archive_name": archive_name,
                    "repository_path": repository_path,
                    "git_blob_sha1": header_parts[2],
                }
            )
    return records


def manifest_status(record: dict, manifests: dict[str, dict]) -> str:
    manifest = manifests[record["ecosystem"]]
    name = record["package_name"]
    if name not in manifest:
        return "missing_from_manifest"
    value = manifest[name]
    if record["dataset_category"] == "malicious_intent":
        return "verified" if value is None else "category_mismatch"
    if not isinstance(value, list):
        return "category_mismatch"
    version = record["version"]
    return (
        "verified"
        if version is None or version in {str(item) for item in value}
        else "version_not_listed"
    )


def choose(
    records: list[dict], commit: str, ecosystem: str, category: str, count: int
) -> list[dict]:
    eligible = [
        item
        for item in records
        if item["ecosystem"] == ecosystem
        and item["dataset_category"] == category
        and item["manifest_status"] == "verified"
    ]
    eligible.sort(
        key=lambda item: hashlib.sha256(f"{commit}:{item['repository_path']}".encode()).hexdigest()
    )
    chosen = []
    seen_packages = set()
    for item in eligible:
        if item["package_name"] in seen_packages:
            continue
        selected = dict(item)
        selected["selection_score_sha256"] = hashlib.sha256(
            f"{commit}:{item['repository_path']}".encode()
        ).hexdigest()
        selected["malware_type"] = (
            "malicious_intent" if category == "malicious_intent" else "compromised"
        )
        selected["behavior_category"] = "unclassified_by_official_metadata"
        selected["archive_sha256"] = None
        selected["downloaded"] = False
        selected["extracted"] = False
        chosen.append(selected)
        seen_packages.add(item["package_name"])
        if len(chosen) == count:
            return chosen
    raise RuntimeError(
        f"not enough verified distinct candidates for {ecosystem}/{category}: {len(chosen)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", type=Path, required=True)
    parser.add_argument("--npm-manifest", type=Path, required=True)
    parser.add_argument("--pypi-manifest", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--exclude-paths-json", type=Path)
    parser.add_argument("--json-output", type=Path, required=True)
    parser.add_argument("--csv-output", type=Path, required=True)
    args = parser.parse_args()
    manifests = {
        "npm": json.loads(args.npm_manifest.read_text(encoding="utf-8")),
        "pypi": json.loads(args.pypi_manifest.read_text(encoding="utf-8")),
    }
    records = parse_tree(args.tree)
    excluded_paths = set()
    if args.exclude_paths_json:
        excluded_payload = json.loads(args.exclude_paths_json.read_text(encoding="utf-8"))
        excluded_paths = {
            item["repository_path"]
            for item in excluded_payload.get("records", [])
            if not item.get("archive_safe", False)
        }
        records = [item for item in records if item["repository_path"] not in excluded_paths]
    for record in records:
        record["manifest_status"] = manifest_status(record, manifests)
    candidates = []
    for ecosystem in ("npm", "pypi"):
        candidates.extend(choose(records, args.commit, ecosystem, "malicious_intent", 15))
        candidates.extend(choose(records, args.commit, ecosystem, "compromised_lib", 5))
    for index, candidate in enumerate(candidates, 1):
        candidate["sample_id"] = f"datadog_{candidate['ecosystem']}_{index:03d}"
        candidate["ground_truth"] = "malicious"
        candidate["ground_truth_model_visible"] = False
    counts = {}
    for candidate in candidates:
        key = f"{candidate['ecosystem']}/{candidate['malware_type']}"
        counts[key] = counts.get(key, 0) + 1
    payload = {
        "schema_version": "1.0",
        "repository": "DataDog/malicious-software-packages-dataset",
        "commit": args.commit,
        "selection_method": "distinct package names sorted by SHA256(commit:path)",
        "behavior_classification_note": (
            "Official metadata does not provide behavior labels; no behavior was inferred."
        ),
        "archive_handling": "metadata_only_not_downloaded_not_extracted",
        "excluded_repository_paths": sorted(excluded_paths),
        "counts": counts,
        "candidates": candidates,
    }
    args.json_output.parent.mkdir(parents=True, exist_ok=True)
    if args.json_output.exists() or args.csv_output.exists():
        raise FileExistsError("refusing to overwrite candidate output")
    args.json_output.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with args.csv_output.open("x", encoding="utf-8", newline="") as stream:
        fieldnames = list(candidates[0].keys())
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(candidates)
    print(json.dumps({"selected": len(candidates), "counts": counts}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
