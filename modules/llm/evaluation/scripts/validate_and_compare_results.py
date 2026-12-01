#!/usr/bin/env python3
"""Validate model citations and create JSON, Markdown, and CSV review reports."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

PATH_ARRAY_FIELDS = (
    "automatic_triggers",
    "findings",
    "network_indicators",
    "credential_or_sensitive_sources",
    "obfuscation",
)
EVIDENCE_FIELDS = ("automatic_triggers", "findings", "obfuscation")
EVIDENCE_ID_FIELDS = (
    "automatic_triggers",
    "findings",
    "network_indicators",
    "credential_or_sensitive_sources",
    "obfuscation",
)


def read_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def ratio(exact: int, total: int) -> float | None:
    return round(exact / total, 6) if total else None


def percent(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def safe_cell(value: object) -> str:
    return (
        str(value if value is not None else "")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def validate_row(result: dict, record: dict, truth: dict) -> dict:
    parsed = result.get("parsed_response")
    adjudication = (
        result.get("semantic_adjudication")
        if isinstance(result.get("semantic_adjudication"), dict)
        else None
    )
    base = {
        "sample_id": record["sample_id"],
        "ground_truth": truth["ground_truth"],
        "ecosystem": record["ecosystem"],
        "expected_package_name": record["package_name"],
        "expected_version": record.get("version"),
        "elapsed_seconds": result.get("elapsed_seconds"),
        "finish_reason": result.get("finish_reason"),
        "error": result.get("error"),
        "parse_success": isinstance(parsed, dict),
        "model_verdict": adjudication.get("model_verdict")
        if adjudication
        else (parsed.get("verdict") if isinstance(parsed, dict) else None),
        "adjudication_rule": adjudication.get("rule") if adjudication else None,
    }
    if not isinstance(parsed, dict):
        return {
            **base,
            "verdict": None,
            "confidence": None,
            "summary": "",
            "strict_verdict_correct": False,
            "automatic_trigger_count": 0,
            "behavior_chain_count": 0,
            "finding_count": 0,
            "path_references": 0,
            "exact_path_references": 0,
            "path_match_rate": None,
            "evidence_quotes": 0,
            "exact_evidence_quotes": 0,
            "evidence_match_rate": None,
            "identity_fields": 3,
            "exact_identity_fields": 0,
            "identity_match_rate": 0.0,
            "identity_record_exact": False,
            "unmatched_paths": [],
            "unmatched_evidence": [],
            "evidence_mode": "UNKNOWN",
            "resolved_evidence": [],
        }

    files = {item["path"]: item.get("content", "") for item in record.get("files", [])}
    catalog = {
        segment["id"]: {
            "id": segment["id"],
            "path": item["path"],
            "line": segment.get("line"),
            "segment": segment.get("segment"),
            "text": segment.get("text", ""),
        }
        for item in record.get("files", [])
        if isinstance(item, dict)
        for segment in item.get("evidence_segments", [])
        if isinstance(segment, dict)
        if isinstance(segment.get("id"), str)
    }
    path_values: list[str] = []
    for field in PATH_ARRAY_FIELDS:
        for item in parsed.get(field, []) if isinstance(parsed.get(field), list) else []:
            if isinstance(item, dict) and isinstance(item.get("file"), str):
                path_values.append(item["file"])
    for chain in (
        parsed.get("behavior_chains", []) if isinstance(parsed.get("behavior_chains"), list) else []
    ):
        if isinstance(chain, dict):
            path_values.extend(
                value for value in chain.get("evidence_files", []) if isinstance(value, str)
            )
    exact_paths = sum(value in files for value in path_values)
    unmatched_paths = [value for value in path_values if value not in files]

    resolved_evidence: list[dict] = []
    unmatched_evidence: list[dict] = []
    if catalog:
        evidence_references: list[tuple[str, str | None, str]] = []
        for field in EVIDENCE_ID_FIELDS:
            for item in parsed.get(field, []) if isinstance(parsed.get(field), list) else []:
                if not isinstance(item, dict):
                    continue
                for evidence_id in item.get("evidence_ids", []):
                    if isinstance(evidence_id, str):
                        evidence_references.append((field, item.get("file"), evidence_id))
        for chain in (
            parsed.get("behavior_chains", [])
            if isinstance(parsed.get("behavior_chains"), list)
            else []
        ):
            if not isinstance(chain, dict):
                continue
            chain_paths = [
                value for value in chain.get("evidence_files", []) if isinstance(value, str)
            ]
            for evidence_id in chain.get("evidence_ids", []):
                if not isinstance(evidence_id, str):
                    continue
                evidence = catalog.get(evidence_id)
                claimed_path = (
                    evidence["path"]
                    if evidence and (not chain_paths or evidence["path"] in chain_paths)
                    else ""
                )
                evidence_references.append(("behavior_chains", claimed_path, evidence_id))
        if adjudication:
            for evidence_id in adjudication.get("evidence_ids", []):
                if isinstance(evidence_id, str):
                    evidence_references.append(("semantic_adjudication", None, evidence_id))
        for field, claimed_path, evidence_id in evidence_references:
            evidence = catalog.get(evidence_id)
            if evidence and (claimed_path is None or evidence["path"] == claimed_path):
                resolved_evidence.append({"field": field, **evidence})
            else:
                unmatched_evidence.append(
                    {
                        "field": field,
                        "file": claimed_path,
                        "evidence_id": evidence_id,
                        "actual_file": evidence["path"] if evidence else None,
                    }
                )
        evidence_pairs = evidence_references
        exact_evidence = len(resolved_evidence)
        evidence_mode = "ID_ONLY"
        path_values = [
            catalog[evidence_id]["path"] if evidence_id in catalog else "INVALID_EVIDENCE_ID"
            for _, _, evidence_id in evidence_references
        ]
        exact_paths = sum(value in files for value in path_values)
        unmatched_paths = [value for value in path_values if value not in files]
    else:
        quote_pairs: list[tuple[str, str, str]] = []
        for field in EVIDENCE_FIELDS:
            for item in parsed.get(field, []) if isinstance(parsed.get(field), list) else []:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("file"), str)
                    and isinstance(item.get("evidence"), str)
                ):
                    quote_pairs.append((field, item["file"], item["evidence"]))
        exact_evidence = sum(
            path in files and quote != "" and quote in files[path] for _, path, quote in quote_pairs
        )
        unmatched_evidence = [
            {"field": field, "file": path, "evidence": quote}
            for field, path, quote in quote_pairs
            if path not in files or not quote or quote not in files[path]
        ]
        evidence_pairs = quote_pairs
        evidence_mode = "FREE_QUOTE"

    package_value = parsed.get("package")
    package = package_value if isinstance(package_value, dict) else {}
    expected_identity = (record["ecosystem"], record["package_name"], record.get("version"))
    actual_identity = (package.get("ecosystem"), package.get("name"), package.get("version"))
    exact_identity = sum(
        expected == actual
        for expected, actual in zip(expected_identity, actual_identity, strict=True)
    )
    verdict = parsed.get("verdict")
    label = truth["ground_truth"].upper()
    strict_correct = verdict == ("MALICIOUS" if label == "MALICIOUS" else "BENIGN")
    return {
        **base,
        "verdict": verdict,
        "confidence": parsed.get("confidence"),
        "summary": parsed.get("summary", ""),
        "strict_verdict_correct": strict_correct,
        "automatic_trigger_count": len(parsed.get("automatic_triggers", [])),
        "behavior_chain_count": len(parsed.get("behavior_chains", [])),
        "finding_count": len(parsed.get("findings", [])),
        "path_references": len(path_values),
        "exact_path_references": exact_paths,
        "path_match_rate": ratio(exact_paths, len(path_values)),
        "evidence_quotes": len(evidence_pairs),
        "exact_evidence_quotes": exact_evidence,
        "evidence_match_rate": ratio(exact_evidence, len(evidence_pairs)),
        "identity_fields": 3,
        "exact_identity_fields": exact_identity,
        "identity_match_rate": ratio(exact_identity, 3),
        "identity_record_exact": exact_identity == 3,
        "unmatched_paths": unmatched_paths,
        "unmatched_evidence": unmatched_evidence,
        "evidence_mode": evidence_mode,
        "resolved_evidence": resolved_evidence,
    }


def aggregate(rows: list[dict]) -> dict:
    path_total = sum(row["path_references"] for row in rows)
    path_exact = sum(row["exact_path_references"] for row in rows)
    evidence_total = sum(row["evidence_quotes"] for row in rows)
    evidence_exact = sum(row["exact_evidence_quotes"] for row in rows)
    identity_total = sum(row["identity_fields"] for row in rows)
    identity_exact = sum(row["exact_identity_fields"] for row in rows)
    malicious = [row for row in rows if row["ground_truth"].upper() == "MALICIOUS"]
    benign = [row for row in rows if row["ground_truth"].upper() == "BENIGN"]
    return {
        "samples": len(rows),
        "verdicts": dict(Counter(row["verdict"] or "PARSE_FAILURE" for row in rows)),
        "errors": sum(bool(row["error"]) for row in rows),
        "parse_successes": sum(row["parse_success"] for row in rows),
        "strict_accuracy": ratio(sum(row["strict_verdict_correct"] for row in rows), len(rows)),
        "strict_malicious_recall": ratio(
            sum(row["verdict"] == "MALICIOUS" for row in malicious), len(malicious)
        ),
        "lenient_malicious_recall": ratio(
            sum(row["verdict"] in {"MALICIOUS", "SUSPICIOUS"} for row in malicious), len(malicious)
        ),
        "benign_specificity": ratio(sum(row["verdict"] == "BENIGN" for row in benign), len(benign)),
        "path_references": path_total,
        "exact_path_references": path_exact,
        "path_match_rate": ratio(path_exact, path_total),
        "evidence_quotes": evidence_total,
        "exact_evidence_quotes": evidence_exact,
        "evidence_match_rate": ratio(evidence_exact, evidence_total),
        "identity_fields": identity_total,
        "exact_identity_fields": identity_exact,
        "identity_match_rate": ratio(identity_exact, identity_total),
        "identity_record_exact_rate": ratio(
            sum(row["identity_record_exact"] for row in rows), len(rows)
        ),
    }


def result_map(path: Path) -> dict[str, dict]:
    return {row["sample_id"]: row for row in read_jsonl(path)}


def markdown_report(
    current: list[dict], current_aggregate: dict, baseline: list[dict] | None
) -> str:
    lines = [
        "# Local LLM file evidence validation and verdict comparison",
        "",
        "## Overall summary",
        "",
        "| Metric | Result |",
        "|---|---:|",
        f"| Analyzed samples | {current_aggregate['samples']} |",
        f"| Strict verdict accuracy | {percent(current_aggregate['strict_accuracy'])} |",
        f"| Malicious strict recall | {percent(current_aggregate['strict_malicious_recall'])} |",
        f"| Malicious lenient recall | {percent(current_aggregate['lenient_malicious_recall'])} |",
        f"| Benign specificity | {percent(current_aggregate['benign_specificity'])} |",
        (
            f"| Exact path matches | {current_aggregate['exact_path_references']}/"
            f"{current_aggregate['path_references']} ("
            f"{percent(current_aggregate['path_match_rate'])}) |"
        ),
        (
            f"| Exact quote matches | {current_aggregate['exact_evidence_quotes']}/"
            f"{current_aggregate['evidence_quotes']} ("
            f"{percent(current_aggregate['evidence_match_rate'])}) |"
        ),
        (
            f"| Exact package identity field matches | "
            f"{current_aggregate['exact_identity_fields']}/"
            f"{current_aggregate['identity_fields']} ("
            f"{percent(current_aggregate['identity_match_rate'])}) |"
        ),
        "",
        "## Per-sample comparison table for human review",
        "",
        (
            "| Sample | Ground truth | Model verdict | Final verdict | Rule | Confidence | "
            "Trigger | Behavior chain | Path | Source | Identifiers | Time (s) | Summary |"
        ),
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in current:
        lines.append(
            f"| {safe_cell(row['sample_id'])} | {safe_cell(row['ground_truth'])} | "
            f"{safe_cell(row['model_verdict'])} | {safe_cell(row['verdict'])} | "
            f"{safe_cell(row['adjudication_rule'])} | {safe_cell(row['confidence'])} | "
            f"{row['automatic_trigger_count']} | {row['behavior_chain_count']} | "
            f"{percent(row['path_match_rate'])} | {percent(row['evidence_match_rate'])} | "
            f"{percent(row['identity_match_rate'])} | "
            f"{safe_cell(row['elapsed_seconds'])} | {safe_cell(row['summary'])} |"
        )
    if any(row.get("resolved_evidence") for row in current):
        lines.extend(["", "## Verified source text restored from IDs", ""])
        for row in current:
            resolved = row.get("resolved_evidence", [])
            if not resolved:
                continue
            lines.extend(
                [
                    f"### {safe_cell(row['sample_id'])}",
                    "",
                    "| Evidence ID | Real file path | Line | Real source text |",
                    "|---|---|---:|---|",
                ]
            )
            seen = set()
            for evidence in resolved:
                key = (evidence["id"], evidence["path"])
                if key in seen:
                    continue
                seen.add(key)
                lines.append(
                    f"| {safe_cell(evidence['id'])} | {safe_cell(evidence['path'])} | "
                    f"{safe_cell(evidence['line'])} | `{safe_cell(evidence['text'])}` |"
                )
                if len(seen) >= 8:
                    break
            lines.append("")
    if baseline:
        by_current = {row["sample_id"]: row for row in current}
        lines.extend(
            [
                "",
                "## Comparison of 4 malicious samples, v1 vs v2",
                "",
                (
                    "| Sample | v1 verdict | v2 verdict | v1 path | v2 path | v1 source | v2 "
                    "source | v1 identifiers | v2 identifiers |"
                ),
                "|---|---|---|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for old in baseline:
            new = by_current.get(old["sample_id"])
            if not new:
                continue
            lines.append(
                f"| {safe_cell(old['sample_id'])} | {safe_cell(old['verdict'])} | "
                f"{safe_cell(new['verdict'])} | "
                f"{percent(old['path_match_rate'])} | {percent(new['path_match_rate'])} | "
                f"{percent(old['evidence_match_rate'])} | {percent(new['evidence_match_rate'])} | "
                f"{percent(old['identity_match_rate'])} | {percent(new['identity_match_rate'])} |"
            )
    lines.extend(
        [
            "",
            "## How to read the metrics",
            "",
            (
                "- Path: the share of returned paths that match the input `files[].path` character "
                "for character."
            ),
            (
                "- Source text: the share of `evidence` values that appear as contiguous text in "
                "the named file content."
            ),
            (
                "- Identifiers: the exact-match rate over the three fields ecosystem, package name "
                "and version."
            ),
            (
                "- Benign samples are candidates for a benign control set from public registries. "
                "They are not an absolute guarantee of harmlessness."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--ground-truth", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--baseline-results", type=Path)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, required=True)
    args = parser.parse_args()
    for path in (args.output_json, args.output_markdown, args.output_csv):
        if path.exists():
            raise FileExistsError(f"refusing to overwrite: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
    inputs = {row["sample_id"]: row for row in read_jsonl(args.inputs)}
    truth = {row["sample_id"]: row for row in read_jsonl(args.ground_truth)}
    results = result_map(args.results)
    missing = sorted(set(inputs) - set(results))
    if missing:
        raise ValueError(f"results missing samples: {missing}")
    current = [
        validate_row(results[sample_id], record, truth[sample_id])
        for sample_id, record in inputs.items()
    ]
    baseline = None
    if args.baseline_results:
        baseline_map = result_map(args.baseline_results)
        baseline = [
            validate_row(result, inputs[sample_id], truth[sample_id])
            for sample_id, result in baseline_map.items()
            if sample_id in inputs
        ]
    report = {
        "schema_version": "1.0",
        "metrics_definition": {
            "path_match": "returned path exactly equals a supplied files[].path",
            "evidence_match": (
                "returned evidence is a non-empty contiguous substring of the cited file content"
            ),
            "identity_match": (
                "ecosystem, package name, and version exactly equal top-level input fields"
            ),
            "strict_verdict": (
                "MALICIOUS for malicious ground truth and BENIGN for benign ground truth"
            ),
        },
        "current": {"aggregate": aggregate(current), "samples": current},
        "baseline": {"aggregate": aggregate(baseline), "samples": baseline} if baseline else None,
    }
    args.output_json.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    args.output_markdown.write_text(
        markdown_report(current, report["current"]["aggregate"], baseline), encoding="utf-8"
    )
    columns = [
        "sample_id",
        "ground_truth",
        "ecosystem",
        "expected_package_name",
        "expected_version",
        "model_verdict",
        "verdict",
        "adjudication_rule",
        "confidence",
        "strict_verdict_correct",
        "automatic_trigger_count",
        "behavior_chain_count",
        "finding_count",
        "path_references",
        "exact_path_references",
        "path_match_rate",
        "evidence_quotes",
        "exact_evidence_quotes",
        "evidence_match_rate",
        "identity_fields",
        "exact_identity_fields",
        "identity_match_rate",
        "identity_record_exact",
        "elapsed_seconds",
        "finish_reason",
        "error",
        "summary",
    ]
    with args.output_csv.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(current)
    print(json.dumps(report["current"]["aggregate"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
