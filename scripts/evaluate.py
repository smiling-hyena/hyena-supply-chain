"""Evaluate versioned verdict records without bundling a real package dataset."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from hyena_contracts import EvaluationRecord, VerdictLabel
from pydantic import TypeAdapter


def evaluate(records: list[EvaluationRecord]) -> dict[str, Any]:
    tp = tn = fp = fn = abstained = 0
    for record in records:
        truth = record.case.ground_truth
        prediction = record.verdict.label
        if prediction in (VerdictLabel.SUSPICIOUS, VerdictLabel.INCONCLUSIVE):
            abstained += 1
        elif prediction is VerdictLabel.MALICIOUS and truth == "malicious":
            tp += 1
        elif prediction is VerdictLabel.MALICIOUS and truth == "benign":
            fp += 1
        elif prediction is VerdictLabel.BENIGN and truth == "benign":
            tn += 1
        elif prediction is VerdictLabel.BENIGN and truth == "malicious":
            fn += 1

    classified = tp + tn + fp + fn
    total = len(records)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {
        "total": total,
        "classified": classified,
        "abstained": abstained,
        "coverage": classified / total if total else 0.0,
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "precision": precision,
        "recall": recall,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    records = TypeAdapter(list[EvaluationRecord]).validate_json(
        args.manifest.read_text(encoding="utf-8")
    )
    print(json.dumps(evaluate(records), indent=2))


if __name__ == "__main__":
    main()
