#!/usr/bin/env python3
"""Compare independently generated evaluation metrics and enforce common quality gates."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

GATES = {
    "benign_false_positive_rate": ("max", 0.20),
    "malicious_relaxed_recall": ("min", 0.80),
    "malicious_strict_recall": ("min_exclusive", 0.0),
    "parse_success_rate": ("min", 1.0),
    "evidence_id_match_rate": ("min", 1.0),
}


def flatten_metrics(value: dict[str, Any]) -> dict[str, Any]:
    # Integration reports store final-stage metrics under several historical keys.
    result = dict(value)
    for key in ("llm_final", "final", "final_metrics", "postprocessed"):
        candidate = value.get(key)
        if isinstance(candidate, dict):
            result.update(candidate)
            break
    stages = value.get("stages")
    if isinstance(stages, dict) and isinstance(stages.get("llm_final"), dict):
        result.update(stages["llm_final"])
    json_metrics = value.get("json")
    if isinstance(json_metrics, dict) and isinstance(json_metrics.get("results"), int):
        total = json_metrics["results"]
        successes = json_metrics.get("parse_successes")
        if isinstance(successes, int):
            result["parse_success_rate"] = successes / total if total else 0.0
    grounding = value.get("grounding")
    if isinstance(grounding, dict):
        result["evidence_id_match_rate"] = grounding.get("citation_match_rate")
    return result


def gate(metric: str, value: object) -> bool:
    if not isinstance(value, (int, float)):
        return False
    operation, threshold = GATES[metric]
    if operation == "max":
        return value <= threshold
    if operation == "min":
        return value >= threshold
    return value > threshold


def parse_candidate(value: str) -> tuple[str, Path]:
    parts = value.split("=", 1)
    if len(parts) != 2 or not parts[0]:
        raise argparse.ArgumentTypeError("candidate must be NAME=METRICS_JSON")
    return parts[0], Path(parts[1])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", action="append", type=parse_candidate, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-csv", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    args = parser.parse_args()
    for output in (args.output_json, args.output_csv, args.output_markdown):
        if output.exists():
            raise FileExistsError(f"refusing to overwrite {output}")

    rows = []
    for name, path in args.candidate:
        metrics = flatten_metrics(json.loads(path.read_text(encoding="utf-8-sig")))
        row = {"candidate": name}
        for metric in GATES:
            row[metric] = metrics.get(metric)
            row[f"{metric}_passed"] = gate(metric, metrics.get(metric))
        row["all_gates_passed"] = all(row[f"{metric}_passed"] for metric in GATES)
        rows.append(row)

    payload = {"quality_gates": GATES, "candidates": rows}
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    with args.output_csv.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    columns = ["candidate", *GATES, "all_gates_passed"]
    lines = [
        "# Ablation comparison",
        "",
        "| " + " | ".join(columns) + " |",
        "|" + "---|" * len(columns),
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(column, "")) for column in columns) + " |")
    lines.extend(
        [
            "",
            "Strict malicious recall counts only MALICIOUS. Relaxed recall counts "
            "MALICIOUS or SUSPICIOUS.",
            "A SUSPICIOUS or MALICIOUS label on benign input is a false positive.",
        ]
    )
    args.output_markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
