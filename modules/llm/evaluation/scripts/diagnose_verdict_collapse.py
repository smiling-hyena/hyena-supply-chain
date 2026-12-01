#!/usr/bin/env python3
"""Classify SAST/LLM failures without reading or executing package artifacts."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line]


def indexed(path: Path) -> dict[str, dict[str, Any]]:
    return {str(row["sample_id"]): row for row in read_jsonl(path)}


def parsed(result: dict[str, Any] | None) -> dict[str, Any]:
    value = (result or {}).get("parsed_response")
    return value if isinstance(value, dict) else {}


def label(result: dict[str, Any] | None) -> str:
    value = parsed(result).get("verdict")
    return str(value) if value else "ERROR"


def cited_ids(value: object) -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"evidence_ids", "evidence_signal_ids"} and isinstance(child, list):
                found.extend(str(item) for item in child)
            else:
                found.extend(cited_ids(child))
    elif isinstance(value, list):
        for child in value:
            found.extend(cited_ids(child))
    return list(dict.fromkeys(found))


GROUP_RULES = {
    "process_execution": ("process", "subprocess", "command-execution"),
    "dynamic_execution": ("dynamic-execution", "exec", "eval"),
    "payload_decoding": ("decode", "base64", "obfuscat"),
    "platform_compatibility": ("platform", "sys-platform"),
    "environment_access": ("environment", "secret-env", "process.env"),
    "network_client": ("http", "request", "socket", "network"),
    "build_or_packaging": ("build", "install-hook", "lifecycle"),
    "development_context": ("development", "test", "docs", "example"),
}


def signal_text(truth: dict[str, Any], model_input: dict[str, Any]) -> str:
    pieces = [str(item) for item in truth.get("sast_signals", [])]
    for file_item in model_input.get("files", []):
        for segment in file_item.get("evidence_segments", []):
            pieces.extend(
                str(segment.get(key, ""))
                for key in ("signal_type", "tier", "entry_point", "evidence_kind")
            )
    return " ".join(pieces).lower()


def groups(truth: dict[str, Any], model_input: dict[str, Any], raw: dict[str, Any]) -> list[str]:
    text = signal_text(truth, model_input)
    found = [name for name, terms in GROUP_RULES.items() if any(term in text for term in terms)]
    has_evidence = bool(truth.get("has_sast_evidence"))
    if not has_evidence:
        found.append("no_sast_evidence")
    if truth.get("install_hook_signal") and "complete" not in text:
        found.append("install_hook_without_complete_chain")
    if has_evidence and "complete" not in text:
        found.append("context_without_complete_chain")
    decision = parsed(raw)
    confidence = decision.get("confidence")
    if label(raw) == "SUSPICIOUS" and (not cited_ids(decision) or confidence in {0, 1}):
        found.append("confidence_verdict_contradiction")
    if model_input.get("sast_evidence_truncated"):
        found.append("input_truncated")
    return list(dict.fromkeys(found or ["uncategorized"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--raw-results", type=Path, required=True)
    parser.add_argument("--final-results", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, required=True)
    args = parser.parse_args()
    for output in (args.output_json, args.output_csv):
        if output.exists():
            raise FileExistsError(f"refusing to overwrite {output}")

    inputs, raw, final = (
        indexed(args.inputs),
        indexed(args.raw_results),
        indexed(args.final_results),
    )
    truth_rows = read_jsonl(args.truth)
    rows: list[dict[str, Any]] = []
    grouped: dict[str, list[str]] = defaultdict(list)
    for truth in truth_rows:
        sample_id = str(truth["sample_id"])
        raw_result = raw.get(sample_id)
        final_result = final.get(sample_id)
        categories = groups(truth, inputs.get(sample_id, {}), raw_result or {})
        for category in categories:
            grouped[category].append(sample_id)
        decision = parsed(raw_result)
        rows.append(
            {
                "sample_id": sample_id,
                "ground_truth": truth.get("ground_truth"),
                "sast_verdict": truth.get("sast_verdict"),
                "raw_verdict": label(raw_result),
                "final_verdict": label(final_result),
                "confidence": decision.get("confidence"),
                "evidence_ids": ";".join(cited_ids(decision)),
                "groups": ";".join(categories),
                "rule": ((final_result or {}).get("semantic_adjudication") or {}).get("rule", ""),
            }
        )

    summary = {
        "records": len(rows),
        "ground_truth": dict(Counter(row["ground_truth"] for row in rows)),
        "raw_verdicts": dict(Counter(row["raw_verdict"] for row in rows)),
        "final_verdicts": dict(Counter(row["final_verdict"] for row in rows)),
        "groups": {
            name: {"count": len(ids), "representative_sample_ids": ids[:5]}
            for name, ids in sorted(grouped.items())
        },
    }
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    args.output_csv.parent.mkdir(parents=True, exist_ok=True)
    with args.output_csv.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]) if rows else ["sample_id"])
        writer.writeheader()
        writer.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
