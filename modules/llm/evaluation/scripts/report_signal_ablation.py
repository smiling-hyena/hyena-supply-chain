#!/usr/bin/env python3
"""Write a short Korean comparison report for separated LLM evaluation results."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter
from pathlib import Path
from typing import Any


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def percent(value: float | None) -> str:
    return "not measurable" if value is None else f"{value * 100:.1f}%"


def label_metrics(
    rows: list[dict[str, Any]], truth: dict[str, str], label_key: str
) -> dict[str, Any]:
    malicious = [row for row in rows if truth[row["sample_id"]] == "MALICIOUS"]
    benign = [row for row in rows if truth[row["sample_id"]] == "BENIGN"]
    labels = Counter(str(row.get(label_key) or "ERROR") for row in rows)
    return {
        "labels": dict(labels),
        "strict_malicious_recall": ratio(
            sum(row.get(label_key) == "malicious" for row in malicious), len(malicious)
        ),
        "lenient_malicious_recall": ratio(
            sum(row.get(label_key) in {"malicious", "suspicious"} for row in malicious),
            len(malicious),
        ),
        "benign_false_positive_rate": ratio(
            sum(row.get(label_key) in {"malicious", "suspicious"} for row in benign),
            len(benign),
        ),
    }


def time_metrics(rows: list[dict[str, Any]], key: str) -> dict[str, float | None]:
    values = [float(row[key]) for row in rows if isinstance(row.get(key), (int, float))]
    return {
        "total": sum(values) if values else None,
        "average": statistics.mean(values) if values else None,
        "median": statistics.median(values) if values else None,
    }


def stage_time_metrics(rows: list[dict[str, Any]] | None) -> dict[str, float | None] | None:
    return time_metrics(rows, "sast_elapsed_seconds") if rows is not None else None


def render_report(
    *,
    candidate: str,
    raw_rows: list[dict[str, Any]],
    final_rows: list[dict[str, Any]],
    truth: dict[str, str],
    sast_rows: list[dict[str, Any]] | None = None,
) -> str:
    raw_metrics = label_metrics(raw_rows, truth, "raw_model_label")
    final_metrics = label_metrics(final_rows, truth, "final_label")
    model_time = time_metrics(raw_rows, "elapsed_seconds")
    rule_time = time_metrics(final_rows, "postprocess_elapsed_seconds")
    total_time = time_metrics(final_rows, "total_pipeline_elapsed_seconds")
    sast_time = stage_time_metrics(sast_rows)
    changed = sum(
        raw.get("raw_model_label") != final.get("final_label")
        for raw, final in zip(raw_rows, final_rows, strict=True)
    )
    errors = sum(bool(row.get("error")) for row in raw_rows)
    probability_available = sum(
        isinstance(row.get("model_probability_score"), (int, float)) for row in raw_rows
    )
    sast_lines = (
        ["- SAST time: cannot be measured because this evaluation has no timing metadata"]
        if sast_time is None
        else [
            f"- SAST total: {format_seconds(sast_time['total'])}",
            (
                f"- SAST mean / median: {format_seconds(sast_time['average'])} / "
                f"{format_seconds(sast_time['median'])}"
            ),
        ]
    )
    lines = [
        f"# {candidate} LLM Evaluation Summary",
        "",
        "## Read this first",
        "",
        (
            "- This report does not mix the model's original answers with the answers after the "
            "verified rules are applied."
        ),
        (
            "- The figures come only from the current evaluation data. They cannot be assumed "
            "to apply to other data."
        ),
        (
            "- Actual package contents, paths, and individual sample names are not included in "
            "this report."
        ),
        "",
        "## Result summary",
        "",
        "| Metric | Model raw verdict | After rules |",
        "|---|---:|---:|",
        (
            f"| Malicious found directly as malicious | "
            f"{percent(raw_metrics['strict_malicious_recall'])} | "
            f"{percent(final_metrics['strict_malicious_recall'])} |"
        ),
        (
            f"| Malicious found as malicious or suspicious | "
            f"{percent(raw_metrics['lenient_malicious_recall'])} | "
            f"{percent(final_metrics['lenient_malicious_recall'])} |"
        ),
        (
            f"| Benign wrongly flagged as malicious or suspicious | "
            f"{percent(raw_metrics['benign_false_positive_rate'])} | "
            f"{percent(final_metrics['benign_false_positive_rate'])} |"
        ),
        f"| Answers changed by rules | - | {changed} |",
        f"| Model response errors | {errors} | Same response reused |",
        "",
        "## Time spent",
        "",
        f"- Model response total: {format_seconds(model_time['total'])}",
        (
            f"- Model response mean / median: {format_seconds(model_time['average'])} / "
            f"{format_seconds(model_time['median'])}"
        ),
        *sast_lines,
        f"- Rule application total: {format_seconds(rule_time['total'])}",
        f"- Overall processing total: {format_seconds(total_time['total'])}",
        "",
        "## Verdict distribution and coverage",
        "",
        f"- Raw model verdict distribution: {format_labels(raw_metrics['labels'])}",
        f"- Distribution after rules: {format_labels(final_metrics['labels'])}",
        (
            f"- Per-label internal probability scores computed successfully: "
            f"{probability_available}/{len(raw_rows)}"
        ),
        "",
        "## What to look at next",
        "",
        (
            "1. If benign false positives are high, first check the evidence that read common "
            "APIs in benign libraries as malicious intent."
        ),
        (
            "2. If malicious samples stay only SUSPICIOUS, check whether SAST provides enough "
            "links between trigger, sensitive data, action, and transmission."
        ),
        (
            "3. To change rules based on this evaluation, always keep the tuning data and the "
            "final validation data separate."
        ),
    ]
    return "\n".join(lines) + "\n"


def format_seconds(value: float | None) -> str:
    return "not measurable" if value is None else f"{value:.3f}s"


def format_labels(labels: dict[str, int]) -> str:
    return ", ".join(f"{label}: {count}" for label, count in sorted(labels.items())) or "none"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--raw-results", type=Path, required=True)
    parser.add_argument("--final-results", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument(
        "--stage-timings",
        type=Path,
        help="Optional JSONL with only sample_id and non-negative sast_elapsed_seconds.",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite existing report: {args.output}")
    raw_rows = read_jsonl(args.raw_results)
    final_rows = read_jsonl(args.final_results)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    truth = {
        record["sample_id"]: str(record["ground_truth"]).upper()
        for record in manifest.get("records", [])
    }
    raw_ids = [row.get("sample_id") for row in raw_rows]
    final_ids = [row.get("sample_id") for row in final_rows]
    if raw_ids != final_ids or set(raw_ids) != set(truth) or len(raw_ids) != len(set(raw_ids)):
        raise ValueError("raw, final, and manifest sample IDs must match exactly")
    sast_rows = read_jsonl(args.stage_timings) if args.stage_timings else None
    if sast_rows is not None:
        stage_ids = [row.get("sample_id") for row in sast_rows]
        if set(stage_ids) != set(raw_ids) or len(stage_ids) != len(set(stage_ids)):
            raise ValueError("stage timing sample IDs must match raw and final results")
        if any(
            not isinstance(row.get("sast_elapsed_seconds"), (int, float))
            or row["sast_elapsed_seconds"] < 0
            for row in sast_rows
        ):
            raise ValueError("stage timings require non-negative sast_elapsed_seconds")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        render_report(
            candidate=args.candidate,
            raw_rows=raw_rows,
            final_rows=final_rows,
            truth=truth,
            sast_rows=sast_rows,
        ),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
