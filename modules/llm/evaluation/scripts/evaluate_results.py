#!/usr/bin/env python3
"""Summarize JSONL model results without loading or executing package content."""

from __future__ import annotations

import argparse
import json
import statistics
import time
from collections import Counter
from pathlib import Path

from hyena_llm.evaluation import bootstrap_recall_interval, ranking_metrics

VALID_VERDICTS = {"BENIGN", "SUSPICIOUS", "MALICIOUS", "INSUFFICIENT_EVIDENCE"}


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
    parser = argparse.ArgumentParser(description="Summarize static evaluation results.")
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    truth = {}
    ecosystems = {}
    if args.metadata:
        for line in read_text_with_retry(args.metadata).splitlines():
            if line.strip():
                item = json.loads(line)
                if item["sample_id"] in truth:
                    raise ValueError(f"duplicate metadata sample ID: {item['sample_id']}")
                truth[item["sample_id"]] = item.get("ground_truth")
                ecosystems[item["sample_id"]] = item.get("ecosystem", "unknown")
    verdicts = Counter()
    finish_reasons = Counter()
    parse_failures = 0
    errors = 0
    latencies = []
    labeled_pairs = []
    input_characters = []
    confidences = []
    total = 0
    result_ids = set()
    probability_rows = []
    probability_fallbacks = Counter()
    for line in read_text_with_retry(args.results).splitlines():
        if not line.strip():
            continue
        total += 1
        item = json.loads(line)
        sample_id = item.get("sample_id")
        if not isinstance(sample_id, str):
            raise ValueError("result has no string sample_id")
        if sample_id in result_ids:
            raise ValueError(f"duplicate result sample ID: {sample_id}")
        result_ids.add(sample_id)
        if item.get("finish_reason"):
            finish_reasons[str(item["finish_reason"])] += 1
        if isinstance(item.get("input_characters"), int):
            input_characters.append(item["input_characters"])
        if item.get("error"):
            errors += 1
        parsed = item.get("parsed_response")
        if not isinstance(parsed, dict):
            parse_failures += 1
            continue
        verdict = parsed.get("verdict")
        if verdict in VALID_VERDICTS:
            verdicts[verdict] += 1
            label = truth.get(item.get("sample_id"))
            if label in {"benign", "malicious"}:
                labeled_pairs.append((label, verdict))
        confidence = parsed.get("confidence")
        if isinstance(confidence, (int, float)):
            confidences.append(float(confidence))
        elapsed = item.get("elapsed_seconds")
        if isinstance(elapsed, (int, float)):
            latencies.append(float(elapsed))
        probability = item.get("probability_score")
        label = truth.get(sample_id)
        if (
            isinstance(probability, dict)
            and probability.get("method") == "verdict_token_logprobs"
            and isinstance(probability.get("score"), (int, float))
            and label in {"benign", "malicious"}
        ):
            probability_rows.append((sample_id, label, probability["score"]))
        elif isinstance(probability, dict):
            probability_fallbacks[str(probability.get("fallback_reason") or "unknown")] += 1
    if truth:
        missing = sorted(set(truth) - result_ids)
        extra = sorted(result_ids - set(truth))
        if missing or extra:
            raise ValueError(f"result ID mismatch: missing={missing[:10]}, extra={extra[:10]}")
    report = {
        "total": total,
        "verdicts": dict(verdicts),
        "errors": errors,
        "parse_failures": parse_failures,
        "average_latency_seconds": round(sum(latencies) / len(latencies), 6) if latencies else None,
        "median_latency_seconds": round(statistics.median(latencies), 6) if latencies else None,
        "total_latency_seconds": round(sum(latencies), 6) if latencies else None,
        "finish_reasons": dict(finish_reasons),
        "maximum_input_characters": max(input_characters) if input_characters else None,
        "average_input_characters": round(sum(input_characters) / len(input_characters), 2)
        if input_characters
        else None,
        "average_confidence": round(sum(confidences) / len(confidences), 6)
        if confidences
        else None,
        "probability_score_fallbacks": dict(probability_fallbacks),
    }
    if labeled_pairs:
        malicious_total = sum(1 for label, _ in labeled_pairs if label == "malicious")
        benign_total = sum(1 for label, _ in labeled_pairs if label == "benign")
        strict_malicious = sum(
            1 for label, verdict in labeled_pairs if label == "malicious" and verdict == "MALICIOUS"
        )
        lenient_malicious = sum(
            1
            for label, verdict in labeled_pairs
            if label == "malicious" and verdict in {"MALICIOUS", "SUSPICIOUS"}
        )
        report["detection"] = {
            "malicious_samples": malicious_total,
            "benign_samples": benign_total,
            "strict_malicious_detections": strict_malicious,
            "lenient_malicious_detections": lenient_malicious,
            "strict_malicious_recall": strict_malicious / malicious_total
            if malicious_total
            else None,
            "lenient_malicious_recall": lenient_malicious / malicious_total
            if malicious_total
            else None,
            "false_positive_rate": (
                sum(
                    1
                    for label, verdict in labeled_pairs
                    if label == "benign" and verdict in {"MALICIOUS", "SUSPICIOUS"}
                )
                / benign_total
                if benign_total
                else None
            ),
            "mixed_dataset_metrics_meaningful": malicious_total > 0 and benign_total > 0,
        }
        tp = sum(
            1
            for label, verdict in labeled_pairs
            if label == "malicious" and verdict in {"MALICIOUS", "SUSPICIOUS"}
        )
        fn = sum(
            1
            for label, verdict in labeled_pairs
            if label == "malicious" and verdict not in {"MALICIOUS", "SUSPICIOUS"}
        )
        fp = sum(
            1
            for label, verdict in labeled_pairs
            if label == "benign" and verdict in {"MALICIOUS", "SUSPICIOUS"}
        )
        tn = sum(
            1
            for label, verdict in labeled_pairs
            if label == "benign" and verdict not in {"MALICIOUS", "SUSPICIOUS"}
        )
        precision = tp / (tp + fp) if tp + fp and benign_total else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision is not None and recall is not None and precision + recall
            else None
        )
        report["classification"] = {
            "positive_definition": "MALICIOUS_OR_SUSPICIOUS",
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    if probability_rows:
        report["probability_ranking"] = ranking_metrics(probability_rows)
        report["probability_ranking"]["recall_confidence_interval"] = bootstrap_recall_interval(
            probability_rows
        )
        by_ecosystem = {}
        for ecosystem in sorted(set(ecosystems.values())):
            slice_rows = [row for row in probability_rows if ecosystems.get(row[0]) == ecosystem]
            if slice_rows:
                by_ecosystem[ecosystem] = ranking_metrics(slice_rows)
        report["probability_ranking_by_ecosystem"] = by_ecosystem
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        if args.output.exists():
            raise SystemExit(f"refusing to overwrite existing output: {args.output}")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
