from __future__ import annotations

import math

import pytest
from hyena_llm.evaluation import bootstrap_recall_interval, ranking_metrics


def test_ranking_metrics_are_tie_aware_and_report_false_alarm_resolution() -> None:
    rows = [
        ("m1", "malicious", 0.9),
        ("m2", "malicious", 0.8),
        ("b1", "benign", 0.8),
        ("b2", "benign", 0.1),
    ]
    result = ranking_metrics(rows, target_fpr=0.001)

    assert result["roc_auc"] == 0.875
    assert 0 <= result["pr_auc"] <= 1
    operating = result["operating_point"]
    assert operating["allowed_false_positives"] == 0
    assert operating["malicious_recall"] == 0.5


@pytest.mark.parametrize("score", [-0.1, 1.1, math.nan, math.inf])
def test_ranking_metrics_reject_invalid_scores(score: float) -> None:
    with pytest.raises(ValueError, match="finite and between"):
        ranking_metrics([("sample", "malicious", score)])


def test_ranking_metrics_reject_duplicate_ids_and_bootstrap_is_reproducible() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        ranking_metrics([("same", "malicious", 0.8), ("same", "benign", 0.2)])

    rows = [("m", "malicious", 0.9), ("b", "benign", 0.1)]
    assert bootstrap_recall_interval(rows, iterations=20, seed=7) == bootstrap_recall_interval(
        rows, iterations=20, seed=7
    )
