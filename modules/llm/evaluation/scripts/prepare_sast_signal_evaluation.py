#!/usr/bin/env python3
"""Convert fixed SAST benchmark JSONL into label-isolated LLM evidence inputs.

This reads existing JSON results only. It never opens, imports, installs, builds, or
executes collected package contents.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import OrderedDict
from pathlib import Path, PurePosixPath
from typing import Any

FORBIDDEN_VISIBLE_FIELDS = {
    "sample_id",
    "ground_truth",
    "malware_type",
    "dataset_category",
    "repository_path",
    "source_path",
    "sast_verdict",
    "correct",
    "false_positive",
    "false_negative",
}
FORBIDDEN_PATH_PARTS = {"malicious_intent", "compromised_lib", "benign"}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    if path.exists():
        raise FileExistsError(f"refusing to overwrite: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def stable_id(corpus: str, source_id: str) -> str:
    digest = hashlib.sha256(f"{corpus}\0{source_id}".encode()).hexdigest()[:16]
    return f"P{digest}"


def normalized_path(location: object, package_name: str | None) -> str:
    raw = str(location or "__sast__/unknown-location").replace("\\", "/")
    parts = [part for part in PurePosixPath(raw).parts if part not in {"", ".", "/"}]
    if any(part.lower() in FORBIDDEN_PATH_PARTS for part in parts):
        raise ValueError(f"label-bearing path component cannot be model-visible: {raw!r}")

    lowered_name = (package_name or "").lower()
    start = None
    if lowered_name:
        for index, part in enumerate(parts):
            if part.lower() == lowered_name:
                start = index
                break
    if start is None:
        for marker in ("sources", "package"):
            if marker in [part.lower() for part in parts]:
                start = [part.lower() for part in parts].index(marker) + 1
                break
    if start is None:
        while parts and (parts[0].lower() == "tmp" or parts[0].lower().startswith("tmp")):
            parts.pop(0)
    else:
        parts = parts[start:]
    cleaned = "/".join(parts) or "__sast__/unknown-location"
    if any(part.lower() in FORBIDDEN_PATH_PARTS for part in PurePosixPath(cleaned).parts):
        raise ValueError(f"label-bearing path component cannot be model-visible: {cleaned!r}")
    return cleaned


def finding_evidence(record: dict[str, Any]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    package_name = record.get("package") or record.get("project")
    for finding in record.get("findings", []):
        signal_type = finding.get("rule_id") or finding.get("signal_type") or "unknown-signal"
        common = {
            "signal_type": signal_type,
            "tier": finding.get("tier") or "context",
            "entry_point": finding.get("entry_point") or "unknown",
        }
        if isinstance(finding.get("details"), dict) and finding["details"]:
            common["details"] = finding["details"]
        nested = finding.get("evidence")
        if isinstance(nested, list):
            for item in nested:
                if not isinstance(item, dict):
                    continue
                evidence.append(
                    {
                        **common,
                        "path": normalized_path(item.get("location"), package_name),
                        "line": item.get("line"),
                        "text": item.get("excerpt") or f"SAST signal: {signal_type}",
                        "evidence_kind": "source_excerpt"
                        if item.get("excerpt")
                        else "analysis_metadata",
                    }
                )
        else:
            evidence.append(
                {
                    **common,
                    "path": normalized_path(finding.get("location"), package_name),
                    "line": finding.get("line"),
                    "text": finding.get("excerpt") or f"SAST signal: {signal_type}",
                    "evidence_kind": "source_excerpt"
                    if finding.get("excerpt")
                    else "analysis_metadata",
                }
            )
    return evidence


def visible_record(
    record: dict[str, Any],
    sample_id: str,
    max_evidence: int,
    max_excerpt_chars: int,
    max_record_chars: int = 12_000,
) -> tuple[dict[str, Any], dict[str, Any]]:
    all_evidence = finding_evidence(record)
    selected = all_evidence[:max_evidence]
    files: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for index, item in enumerate(selected, 1):
        text = str(item["text"])
        if len(text) > max_excerpt_chars:
            text = text[:max_excerpt_chars]
        segment = {
            "id": f"E{index:04d}",
            "line": item["line"] if isinstance(item.get("line"), int) and item["line"] > 0 else 1,
            "segment": 1,
            "text": text,
            "evidence_kind": item["evidence_kind"],
            "signal_type": item["signal_type"],
            "tier": item["tier"],
            "entry_point": item["entry_point"],
        }
        if item.get("details"):
            segment["details"] = item["details"]
        files.setdefault(item["path"], []).append(segment)

    no_signal = not all_evidence
    if no_signal:
        files["__sast__/no-signals"] = [
            {
                "id": "E0001",
                "line": 1,
                "segment": 1,
                "text": "SAST produced no signal or source excerpt for this package.",
                "evidence_kind": "analysis_metadata",
                "signal_type": "NO_SAST_SIGNAL",
                "tier": "context",
                "entry_point": "unknown",
            }
        ]

    visible = {
        "schema_version": "3.0",
        "sample_id": sample_id,
        "ecosystem": "pypi",
        "package_name": None,
        "version": None,
        "analysis_mode": "STATIC_ONLY",
        "evidence_mode": "SAST_SIGNAL_ID_ONLY",
        "files": [
            {"path": path, "evidence_segments": segments} for path, segments in files.items()
        ],
        "limitations": [],
        "semantic_candidate_mode": "SAST_SIGNALS_ONLY",
        "sast_signal_count": len(record.get("signals", [])),
        "sast_evidence_count": len(all_evidence),
        "sast_evidence_truncated": len(all_evidence) > len(selected),
    }

    kept_count = len(selected)

    def update_limitations() -> None:
        limitations = []
        if no_signal:
            limitations.append(
                "SAST produced no package evidence; do not infer malicious behavior."
            )
        if len(all_evidence) > kept_count:
            limitations.append(
                f"SAST evidence truncated from {len(all_evidence)} to {kept_count} segments."
            )
        kept_excerpt_truncations = sum(
            len(str(item["text"])) > max_excerpt_chars for item in selected[:kept_count]
        )
        if kept_excerpt_truncations:
            limitations.append(
                f"{kept_excerpt_truncations} evidence excerpts were character-truncated."
            )
        visible["limitations"] = limitations
        visible["sast_evidence_truncated"] = len(all_evidence) > kept_count

    update_limitations()
    while (
        len(
            json.dumps(
                {key: value for key, value in visible.items() if key != "sample_id"},
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )
        > max_record_chars
        and kept_count > 1
    ):
        last_file = visible["files"][-1]
        last_file["evidence_segments"].pop()
        if not last_file["evidence_segments"]:
            visible["files"].pop()
        kept_count -= 1
        update_limitations()
    visible_characters = len(
        json.dumps(
            {key: value for key, value in visible.items() if key != "sample_id"},
            ensure_ascii=False,
            separators=(",", ":"),
        )
    )
    if visible_characters > max_record_chars:
        raise ValueError(f"record cannot fit model-visible character budget: {visible_characters}")
    visible["model_visible_characters"] = visible_characters
    truth = {
        "sample_id": sample_id,
        "source_record_id": record.get("archive") or record.get("project"),
        "package_name": record.get("package") or record.get("project"),
        "version": record.get("version"),
        "sast_verdict": record["verdict"],
        "sast_signals": record.get("signals", []),
        "has_sast_evidence": not no_signal,
        "install_hook_signal": "py-install-hook" in record.get("signals", []),
    }
    return visible, truth


def validate_visible(row: dict[str, Any]) -> None:
    stack: list[object] = [{key: value for key, value in row.items() if key != "sample_id"}]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            leaked = FORBIDDEN_VISIBLE_FIELDS.intersection(value)
            if leaked:
                raise ValueError(f"forbidden fields visible to model: {sorted(leaked)}")
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)


def dry_run_ids(truth_rows: list[dict[str, Any]]) -> set[str]:
    malicious = [row for row in truth_rows if row["ground_truth"] == "malicious"]
    benign = [row for row in truth_rows if row["ground_truth"] == "benign"]

    def choose(rows: list[dict[str, Any]], predicates: list[Any]) -> list[dict[str, Any]]:
        chosen: list[dict[str, Any]] = []
        for predicate in predicates:
            candidate = next(
                (row for row in rows if row not in chosen and predicate(row)),
                next(row for row in rows if row not in chosen),
            )
            chosen.append(candidate)
        return chosen

    selected = choose(
        malicious,
        [
            lambda row: not row["has_sast_evidence"],
            lambda row: row["install_hook_signal"],
            lambda row: row["sast_verdict"] == "high_confidence_malicious",
            lambda row: row["sast_verdict"] == "escalate_to_dast",
        ],
    ) + choose(
        benign,
        [
            lambda row: not row["has_sast_evidence"],
            lambda row: row["sast_verdict"] == "escalate_to_dast",
            lambda row: row["has_sast_evidence"],
            lambda row: True,
        ],
    )
    return {row["sample_id"] for row in selected}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sast-result-dir", type=Path, required=True)
    parser.add_argument("--output-inputs", type=Path, required=True)
    parser.add_argument("--output-truth", type=Path, required=True)
    parser.add_argument("--output-dry-run-inputs", type=Path, required=True)
    parser.add_argument("--output-dry-run-truth", type=Path, required=True)
    parser.add_argument("--output-validation", type=Path, required=True)
    parser.add_argument("--max-evidence", type=int, default=160)
    parser.add_argument("--max-excerpt-chars", type=int, default=240)
    parser.add_argument("--max-record-chars", type=int, default=12_000)
    parser.add_argument("--expected-successful", type=int, default=4474)
    args = parser.parse_args()
    if args.max_evidence <= 0 or args.max_excerpt_chars <= 0 or args.max_record_chars <= 0:
        raise ValueError("evidence limits must be positive")

    malicious: list[dict[str, Any]] = read_jsonl(args.sast_result_dir / "malicious.jsonl")
    benign: list[dict[str, Any]] = []
    for offset in (0, 500, 1000, 1500):
        benign.extend(read_jsonl(args.sast_result_dir / f"benign-{offset:04d}.jsonl"))
    retry_path = args.sast_result_dir / "benign-retry-2.jsonl"
    if retry_path.exists():
        retry_by_project = {row["project"]: row for row in read_jsonl(retry_path)}

        def retry_or_original(row: dict[str, Any]) -> dict[str, Any]:
            replacement = retry_by_project.get(row["project"])
            return replacement if replacement is not None else row

        benign = [retry_or_original(row) for row in benign]

    visible_rows: list[dict[str, Any]] = []
    truth_rows: list[dict[str, Any]] = []
    excluded_errors: list[dict[str, Any]] = []
    for corpus, rows in (("malicious", malicious), ("benign", benign)):
        for record in rows:
            source_id = str(record.get("archive") or record.get("project"))
            sample_id = stable_id(corpus, source_id)
            if record.get("verdict") == "analysis_error":
                excluded_errors.append(
                    {"sample_id": sample_id, "ground_truth": corpus, "error": record.get("error")}
                )
                continue
            visible, truth = visible_record(
                record,
                sample_id,
                args.max_evidence,
                args.max_excerpt_chars,
                args.max_record_chars,
            )
            truth["ground_truth"] = corpus
            truth["dataset_category"] = record.get("category") if corpus == "malicious" else None
            validate_visible(visible)
            visible_rows.append(visible)
            truth_rows.append(truth)

    if len(visible_rows) != args.expected_successful:
        raise ValueError(
            f"expected {args.expected_successful} successful records, found {len(visible_rows)}"
        )
    if len({row["sample_id"] for row in visible_rows}) != len(visible_rows):
        raise ValueError("duplicate sample IDs")
    if [row["sample_id"] for row in visible_rows] != [row["sample_id"] for row in truth_rows]:
        raise ValueError("input and ground-truth order mismatch")

    selected_ids = dry_run_ids(truth_rows)
    dry_inputs = [row for row in visible_rows if row["sample_id"] in selected_ids]
    dry_truth = [row for row in truth_rows if row["sample_id"] in selected_ids]
    if len(dry_inputs) != 8:
        raise ValueError(f"expected 8 dry-run records, found {len(dry_inputs)}")

    write_jsonl(args.output_inputs, visible_rows)
    write_jsonl(args.output_truth, truth_rows)
    write_jsonl(args.output_dry_run_inputs, dry_inputs)
    write_jsonl(args.output_dry_run_truth, dry_truth)
    validation = {
        "schema_version": "1.0",
        "records": len(visible_rows),
        "malicious": sum(row["ground_truth"] == "malicious" for row in truth_rows),
        "benign": sum(row["ground_truth"] == "benign" for row in truth_rows),
        "analysis_errors_excluded": len(excluded_errors),
        "dry_run_records": len(dry_inputs),
        "model_visible_forbidden_fields": [],
        "package_identity_visible": False,
        "sast_verdict_visible": False,
        "ground_truth_visible": False,
        "records_without_sast_evidence": sum(not row["has_sast_evidence"] for row in truth_rows),
        "records_with_evidence_truncation": sum(
            row["sast_evidence_truncated"] for row in visible_rows
        ),
        "settings": {
            "max_evidence": args.max_evidence,
            "max_excerpt_chars": args.max_excerpt_chars,
            "max_record_chars": args.max_record_chars,
        },
        "excluded_errors": excluded_errors,
    }
    if args.output_validation.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output_validation}")
    args.output_validation.parent.mkdir(parents=True, exist_ok=True)
    args.output_validation.write_text(
        json.dumps(validation, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({key: value for key, value in validation.items() if key != "excluded_errors"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
