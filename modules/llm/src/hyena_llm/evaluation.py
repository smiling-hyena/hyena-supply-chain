"""Dependency-free ranking metrics for fixed, evaluator-only score artifacts."""

from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Iterable
from typing import Any


def validate_scored_rows(rows: Iterable[tuple[str, str, float]]) -> list[tuple[str, str, float]]:
    checked: list[tuple[str, str, float]] = []
    seen: set[str] = set()
    for sample_id, truth, score in rows:
        if sample_id in seen:
            raise ValueError(f"duplicate prediction ID: {sample_id}")
        seen.add(sample_id)
        if truth not in {"benign", "malicious"}:
            raise ValueError(f"invalid ground truth for {sample_id}: {truth}")
        numeric = float(score)
        if not math.isfinite(numeric) or not 0 <= numeric <= 1:
            raise ValueError(f"score for {sample_id} must be finite and between 0 and 1")
        checked.append((sample_id, truth, numeric))
    return checked


def _recall_at_fpr(rows: list[tuple[str, str, float]], target_fpr: float) -> dict[str, Any]:
    positives = sum(truth == "malicious" for _, truth, _ in rows)
    negatives = sum(truth == "benign" for _, truth, _ in rows)
    allowed_fp = math.floor(target_fpr * negatives)
    groups: dict[float, list[str]] = defaultdict(list)
    for _, truth, score in rows:
        groups[score].append(truth)
    tp = fp = best_tp = best_fp = 0
    threshold: float | None = None
    for score in sorted(groups, reverse=True):
        tp += sum(truth == "malicious" for truth in groups[score])
        fp += sum(truth == "benign" for truth in groups[score])
        if fp <= allowed_fp and tp >= best_tp:
            best_tp, best_fp, threshold = tp, fp, score
    return {
        "target_false_alarm_rate": target_fpr,
        "malicious_recall": best_tp / positives if positives else None,
        "threshold": threshold,
        "false_positives": best_fp,
        "allowed_false_positives": allowed_fp,
        "benign_samples": negatives,
        "malicious_samples": positives,
    }


def _roc_auc(rows: list[tuple[str, str, float]]) -> float | None:
    ordered = sorted(rows, key=lambda row: row[2])
    positives = sum(truth == "malicious" for _, truth, _ in ordered)
    negatives = len(ordered) - positives
    if not positives or not negatives:
        return None
    positive_rank_sum = 0.0
    index = 0
    while index < len(ordered):
        end = index + 1
        while end < len(ordered) and ordered[end][2] == ordered[index][2]:
            end += 1
        average_rank = ((index + 1) + end) / 2
        positive_rank_sum += average_rank * sum(
            truth == "malicious" for _, truth, _ in ordered[index:end]
        )
        index = end
    return (positive_rank_sum - positives * (positives + 1) / 2) / (positives * negatives)


def _pr_auc(rows: list[tuple[str, str, float]]) -> float | None:
    positives = sum(truth == "malicious" for _, truth, _ in rows)
    if not positives:
        return None
    groups: dict[float, list[str]] = defaultdict(list)
    for _, truth, score in rows:
        groups[score].append(truth)
    tp = fp = 0
    previous_recall = area = 0.0
    for score in sorted(groups, reverse=True):
        tp += sum(truth == "malicious" for truth in groups[score])
        fp += sum(truth == "benign" for truth in groups[score])
        recall = tp / positives
        precision = tp / (tp + fp)
        area += precision * (recall - previous_recall)
        previous_recall = recall
    return area


def ranking_metrics(
    rows: Iterable[tuple[str, str, float]], target_fpr: float = 0.001
) -> dict[str, Any]:
    checked = validate_scored_rows(rows)
    if not 0 <= target_fpr <= 1:
        raise ValueError("target FPR must be between 0 and 1")
    return {
        "scored_samples": len(checked),
        "roc_auc": _roc_auc(checked),
        "pr_auc": _pr_auc(checked),
        "operating_point": _recall_at_fpr(checked, target_fpr),
    }


def bootstrap_recall_interval(
    rows: Iterable[tuple[str, str, float]],
    target_fpr: float = 0.001,
    iterations: int = 200,
    seed: int = 42,
) -> dict[str, Any]:
    checked = validate_scored_rows(rows)
    positive = [row for row in checked if row[1] == "malicious"]
    negative = [row for row in checked if row[1] == "benign"]
    if not positive or not negative or iterations < 1:
        return {"iterations": 0, "seed": seed, "lower": None, "upper": None}
    generator = random.Random(seed)
    values: list[float] = []
    for iteration in range(iterations):
        sample = [generator.choice(positive) for _ in positive] + [
            generator.choice(negative) for _ in negative
        ]
        # Bootstrap repeats identities by design; metric functions do not need IDs.
        sample = [
            (f"bootstrap-{iteration}-{index}", truth, score)
            for index, (_, truth, score) in enumerate(sample)
        ]
        value = _recall_at_fpr(sample, target_fpr)["malicious_recall"]
        if isinstance(value, float):
            values.append(value)
    values.sort()
    lower_index = max(0, math.floor(0.025 * (len(values) - 1)))
    upper_index = min(len(values) - 1, math.ceil(0.975 * (len(values) - 1)))
    return {
        "iterations": len(values),
        "seed": seed,
        "lower": values[lower_index] if values else None,
        "upper": values[upper_index] if values else None,
    }
