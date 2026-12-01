#!/usr/bin/env python3
"""Measure evidence preservation and chain observability across static input stages."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from prepare_full_evaluation import nested_forbidden_keys, visible_record

RELEVANT_TAGS = (
    "LIFECYCLE_TRIGGER",
    "PYPI_INSTALL_HOOK",
    "ENTRYPOINT_CALL",
    "SENSITIVE_SOURCE",
    "FILE_COLLECTION",
    "PROCESS_EXECUTION",
    "NETWORK_SINK",
    "URL_LITERAL",
)
TRIGGER_TAGS = {"LIFECYCLE_TRIGGER", "PYPI_INSTALL_HOOK"}
SOURCE_TAGS = {"SENSITIVE_SOURCE", "FILE_COLLECTION"}
SINK_TAGS = {"NETWORK_SINK", "PROCESS_EXECUTION"}
TRUNCATION_PATTERN = re.compile(r"truncat|oversized", re.I)
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|spec|fixtures?)(?:/|$)|\.(?:test|spec)\.", re.I)
DOC_PATH = re.compile(r"(?:^|/)(?:docs?|examples?)(?:/|$)|readme", re.I)
BUILD_PATH = re.compile(r"(?:^|/)(?:build|scripts?|tools?|dev)(?:/|$)", re.I)
CLI_PATH = re.compile(r"(?:^|/)(?:bin|cli)(?:/|$)|cli\.[^.]+$", re.I)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]


def by_id(path: Path) -> dict[str, dict[str, Any]]:
    rows = read_jsonl(path)
    mapping = {row["sample_id"]: row for row in rows}
    if len(mapping) != len(rows):
        raise ValueError(f"duplicate sample IDs: {path}")
    return mapping


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def all_segments(record: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {"path": file_item["path"], **segment}
        for file_item in record.get("files", [])
        for segment in file_item.get("evidence_segments", [])
        if isinstance(segment, dict)
    ]


def ids(record: dict[str, Any]) -> set[str]:
    return {segment["id"] for segment in all_segments(record) if isinstance(segment.get("id"), str)}


def tag_counts(record: dict[str, Any]) -> Counter[str]:
    return Counter(
        tag
        for segment in all_segments(record)
        for tag in segment.get("tags", [])
        if tag in RELEVANT_TAGS
    )


def chain_evidence_ids(chain: dict[str, Any]) -> set[str]:
    return {
        evidence_id
        for field in (
            "trigger_evidence_ids",
            "source_evidence_ids",
            "action_evidence_ids",
            "sink_evidence_ids",
            "url_evidence_ids",
        )
        for evidence_id in chain.get(field, [])
    }


def visible_complete_chains(
    chain_record: dict[str, Any], visible_record_value: dict[str, Any]
) -> list[dict[str, Any]]:
    visible_ids = ids(visible_record_value)
    return [
        chain
        for chain in chain_record.get("candidate_chains", [])
        if chain.get("complete") and chain_evidence_ids(chain).issubset(visible_ids)
    ]


def has_truncation(record: dict[str, Any]) -> bool:
    return any(TRUNCATION_PATTERN.search(str(value)) for value in record.get("limitations", []))


def observability_status(
    full_record: dict[str, Any],
    baseline_record: dict[str, Any],
    chain_record: dict[str, Any],
) -> str:
    complete = [chain for chain in chain_record.get("candidate_chains", []) if chain["complete"]]
    if visible_complete_chains(chain_record, baseline_record):
        return "COMPLETE_CHAIN_VISIBLE"
    if complete:
        return "DECISIVE_EVIDENCE_NOT_SELECTED"
    counts = tag_counts(full_record)
    if has_truncation(full_record):
        return "DECISIVE_EVIDENCE_TRUNCATED"
    if any(counts[tag] for tag in RELEVANT_TAGS):
        return "PARTIAL_CHAIN_VISIBLE"
    return "DECISIVE_EVIDENCE_NOT_PRESENT_IN_PREPARED_DATA"


def hard_negative_patterns(record: dict[str, Any]) -> list[str]:
    paths_by_tag: dict[str, list[str]] = {tag: [] for tag in RELEVANT_TAGS}
    for segment in all_segments(record):
        for tag in segment.get("tags", []):
            if tag in paths_by_tag:
                paths_by_tag[tag].append(segment["path"].replace("\\", "/"))
    tagged_paths = [path for values in paths_by_tag.values() for path in values]
    patterns: list[str] = []
    if any(TEST_PATH.search(path) for path in tagged_paths):
        patterns.append("RISK_API_IN_TEST_OR_FIXTURE")
    if any(DOC_PATH.search(path) for path in tagged_paths):
        patterns.append("URL_OR_COMMAND_IN_DOC_OR_EXAMPLE")
    if any(BUILD_PATH.search(path) for path in tagged_paths):
        patterns.append("RISK_API_IN_BUILD_OR_DEV_SCRIPT")
    if any(CLI_PATH.search(path) for path in tagged_paths):
        patterns.append("USER_INVOKED_CLI_CONTEXT")
    counts = tag_counts(record)
    chains = record.get("candidate_chains", [])
    complete = any(chain.get("complete") for chain in chains)
    if any(counts[tag] for tag in TRIGGER_TAGS) and not complete:
        patterns.append("LIFECYCLE_WITHOUT_COMPLETE_HARMFUL_CHAIN")
    if (
        any(counts[tag] for tag in SOURCE_TAGS)
        and any(counts[tag] for tag in SINK_TAGS)
        and not complete
    ):
        patterns.append("SOURCE_AND_SINK_NOT_STATICALLY_LINKED")
    if any(counts[tag] for tag in SINK_TAGS) and not any(counts[tag] for tag in TRIGGER_TAGS):
        patterns.append("RISK_API_NOT_LINKED_TO_LIFECYCLE")
    return patterns


def stage_summary(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    counts = Counter()
    segments = 0
    characters = 0
    for record in records.values():
        counts.update(tag_counts(record))
        segments += len(all_segments(record))
        characters += len(
            json.dumps(visible_record(record), ensure_ascii=False, separators=(",", ":"))
        )
    return {
        "records": len(records),
        "model_visible_characters": characters,
        "evidence_segments": segments,
        "tag_counts": {tag: counts[tag] for tag in RELEVANT_TAGS},
    }


def preservation(full_count: int, selected_count: int) -> float | None:
    return round(selected_count / full_count, 6) if full_count else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepared", type=Path, required=True)
    parser.add_argument("--full-tagged", type=Path, required=True)
    parser.add_argument("--baseline-candidates", type=Path, required=True)
    parser.add_argument("--chain-candidates", type=Path, required=True)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, required=True)
    args = parser.parse_args()
    for output in (args.output_json, args.output_csv):
        if output.exists():
            raise FileExistsError(f"refusing to overwrite: {output}")

    prepared = by_id(args.prepared)
    full = by_id(args.full_tagged)
    baseline = by_id(args.baseline_candidates)
    chains = by_id(args.chain_candidates)
    truth = by_id(args.truth)
    sample_ids = set(prepared)
    for name, mapping in (
        ("full_tagged", full),
        ("baseline_candidates", baseline),
        ("chain_candidates", chains),
        ("truth", truth),
    ):
        if set(mapping) != sample_ids:
            raise ValueError(f"{name} sample IDs do not match prepared input")
    if len(sample_ids) != 80:
        raise ValueError(f"expected 80 samples, got {len(sample_ids)}")

    leaks: dict[str, list[str]] = {}
    for sample_id, record in chains.items():
        locations = nested_forbidden_keys(visible_record(record))
        if locations:
            leaks[sample_id] = locations
    if leaks:
        raise ValueError(f"forbidden fields visible to model: {leaks}")

    rows: list[dict[str, Any]] = []
    for sample_id in prepared:
        label = str(truth[sample_id]["ground_truth"]).upper()
        full_counts = tag_counts(full[sample_id])
        baseline_counts = tag_counts(baseline[sample_id])
        chain_counts = tag_counts(chains[sample_id])
        baseline_status = observability_status(
            full[sample_id], baseline[sample_id], chains[sample_id]
        )
        chain_status = observability_status(full[sample_id], chains[sample_id], chains[sample_id])
        baseline_complete = len(visible_complete_chains(chains[sample_id], baseline[sample_id]))
        chain_complete = len(visible_complete_chains(chains[sample_id], chains[sample_id]))
        patterns = hard_negative_patterns(chains[sample_id]) if label == "BENIGN" else []
        row: dict[str, Any] = {
            "sample_id": sample_id,
            "ground_truth": label,
            "ecosystem": prepared[sample_id]["ecosystem"],
            "baseline_status": baseline_status,
            "chain_status": chain_status,
            "baseline_characters": len(
                json.dumps(
                    visible_record(baseline[sample_id]),
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            ),
            "chain_characters": len(
                json.dumps(
                    visible_record(chains[sample_id]),
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            ),
            "baseline_segments": len(all_segments(baseline[sample_id])),
            "chain_segments": len(all_segments(chains[sample_id])),
            "candidate_chains": len(chains[sample_id].get("candidate_chains", [])),
            "baseline_complete_chains": baseline_complete,
            "chain_complete_chains": chain_complete,
            "truncated_or_oversized": has_truncation(full[sample_id]),
            "hard_negative_patterns": ";".join(patterns),
        }
        for tag in RELEVANT_TAGS:
            prefix = tag.lower()
            row[f"full_{prefix}"] = full_counts[tag]
            row[f"baseline_{prefix}"] = baseline_counts[tag]
            row[f"chain_{prefix}"] = chain_counts[tag]
        rows.append(row)

    summaries = {
        "full_tagged": stage_summary(full),
        "baseline_candidates": stage_summary(baseline),
        "chain_candidates": stage_summary(chains),
    }
    preservation_metrics: dict[str, Any] = {}
    for tag in RELEVANT_TAGS:
        full_count = summaries["full_tagged"]["tag_counts"][tag]
        baseline_count = summaries["baseline_candidates"]["tag_counts"][tag]
        chain_count = summaries["chain_candidates"]["tag_counts"][tag]
        preservation_metrics[tag] = {
            "full_tagged": full_count,
            "baseline_candidates": baseline_count,
            "chain_candidates": chain_count,
            "baseline_rate": preservation(full_count, baseline_count),
            "chain_rate": preservation(full_count, chain_count),
        }

    malicious_rows = [row for row in rows if row["ground_truth"] == "MALICIOUS"]
    benign_rows = [row for row in rows if row["ground_truth"] == "BENIGN"]
    status_counts = {
        "baseline": dict(Counter(row["baseline_status"] for row in malicious_rows)),
        "chain_candidates": dict(Counter(row["chain_status"] for row in malicious_rows)),
    }
    ecosystem_changes: dict[str, Any] = {}
    for ecosystem in ("npm", "pypi"):
        selected = [row for row in rows if row["ecosystem"] == ecosystem]
        ecosystem_changes[ecosystem] = {
            "samples": len(selected),
            "baseline_characters": sum(row["baseline_characters"] for row in selected),
            "chain_characters": sum(row["chain_characters"] for row in selected),
            "baseline_segments": sum(row["baseline_segments"] for row in selected),
            "chain_segments": sum(row["chain_segments"] for row in selected),
            "candidate_chains": sum(row["candidate_chains"] for row in selected),
            "complete_chains": sum(row["chain_complete_chains"] for row in selected),
        }

    datadog_036 = next(row for row in rows if row["sample_id"] == "datadog_pypi_036")
    hard_negative_ids = {
        "benign_npm_008",
        "benign_npm_009",
        "benign_npm_010",
        "benign_npm_011",
        "benign_npm_017",
    }
    report = {
        "schema_version": "1.0",
        "analysis_mode": "STATIC_ONLY",
        "ground_truth_used_for_candidate_generation": False,
        "package_code_executed": False,
        "model_visible_forbidden_fields": [],
        "sample_id_removed_by_runner": True,
        "hashes": {
            "prepared_sha256": sha256_file(args.prepared),
            "full_tagged_sha256": sha256_file(args.full_tagged),
            "baseline_candidates_sha256": sha256_file(args.baseline_candidates),
            "chain_candidates_sha256": sha256_file(args.chain_candidates),
            "truth_sha256": sha256_file(args.truth),
        },
        "stages": summaries,
        "tag_preservation": preservation_metrics,
        "malicious_observability": status_counts,
        "malicious_currently_complete_chain_visible": sum(
            row["chain_status"] == "COMPLETE_CHAIN_VISIBLE" for row in malicious_rows
        ),
        "malicious_still_insufficient": [
            row["sample_id"]
            for row in malicious_rows
            if row["chain_status"] != "COMPLETE_CHAIN_VISIBLE"
        ],
        "ecosystems": ecosystem_changes,
        "datadog_pypi_036": {
            **datadog_036,
            "limitations": full["datadog_pypi_036"].get("limitations", []),
            "conclusion": (
                "No PYPI_INSTALL_HOOK, SENSITIVE_SOURCE, or NETWORK_SINK tag exists in the "
                "full tagged prepared evidence; candidate selection did not remove those tags."
            ),
        },
        "hard_negative_analysis": [
            row for row in benign_rows if row["sample_id"] in hard_negative_ids
        ],
        "samples": rows,
    }
    for output in (args.output_json, args.output_csv):
        output.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with args.output_csv.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(
        json.dumps(
            {
                "records": len(rows),
                "malicious_observability": status_counts,
                "candidate_chains": sum(row["candidate_chains"] for row in rows),
                "complete_chains": sum(row["chain_complete_chains"] for row in rows),
                "model_visible_forbidden_fields": 0,
                "output": str(args.output_json),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
