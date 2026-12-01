from __future__ import annotations

from typing import Literal
from uuid import uuid4

from hyena_contracts import (
    Ecosystem,
    EvaluationCase,
    EvaluationRecord,
    PackageRef,
    ProducerInfo,
    Verdict,
    VerdictLabel,
)

from scripts.evaluate import evaluate


def _record(
    case_id: str,
    truth: Literal["benign", "malicious"],
    prediction: VerdictLabel,
) -> EvaluationRecord:
    artifact_id = uuid4()
    return EvaluationRecord(
        case=EvaluationCase(
            case_id=case_id,
            package=PackageRef(ecosystem=Ecosystem.NPM, name=case_id, version="1.0.0"),
            ground_truth=truth,
        ),
        verdict=Verdict(
            artifact_id=artifact_id,
            label=prediction,
            risk_score=0.5,
            confidence=0.5,
            rationale="synthetic fixture",
            producer=ProducerInfo(name="test", version="1"),
            model_name="test",
        ),
    )


def test_evaluator_reports_fp_fn_and_abstention() -> None:
    result = evaluate(
        [
            _record("tp", "malicious", VerdictLabel.MALICIOUS),
            _record("fp", "benign", VerdictLabel.MALICIOUS),
            _record("fn", "malicious", VerdictLabel.BENIGN),
            _record("tn", "benign", VerdictLabel.BENIGN),
            _record("abstain", "malicious", VerdictLabel.INCONCLUSIVE),
        ]
    )

    assert result["true_positive"] == 1
    assert result["false_positive"] == 1
    assert result["false_negative"] == 1
    assert result["true_negative"] == 1
    assert result["abstained"] == 1
    assert result["coverage"] == 0.8
