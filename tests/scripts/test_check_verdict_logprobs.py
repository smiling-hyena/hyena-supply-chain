from __future__ import annotations

from typing import Any

from scripts import check_verdict_logprobs as probe


def _alternative(token: str, logprob: float) -> dict[str, Any]:
    return {"token": token, "logprob": logprob}


def _response(content: list[dict[str, Any]]) -> dict[str, Any]:
    return {"choices": [{"logprobs": {"content": content}}]}


def test_three_labels_at_one_position_are_usable() -> None:
    response = _response(
        [
            {
                "token": "benign",
                "top_logprobs": [
                    _alternative("benign", -0.2),
                    _alternative("suspicious", -2.0),
                    _alternative("malicious", -4.0),
                ],
            }
        ]
    )

    report = probe.evaluate(response)

    assert report["usable"] is True
    assert report["labels_visible_at_best_position"] == 3
    assert set(report["probabilities"]) == {"benign", "suspicious", "malicious"}


def test_labels_split_across_positions_fail_closed_with_the_positions_named() -> None:
    """The failure this probe exists for: a tokenizer that never shows all three at once.

    It is reported per position because a probability that is merely unavailable does
    not say whether the labels were missing or merely scattered.
    """

    response = _response(
        [
            {"token": "mal", "top_logprobs": [_alternative("mal", -0.1)]},
            {
                "token": "icious",
                "top_logprobs": [_alternative("icious", -0.1), _alternative("ben", -3.0)],
            },
        ]
    )

    report = probe.evaluate(response)

    assert report["usable"] is False
    assert report["fallback_reason"] == "candidate_tokens_incomplete"
    assert report["labels_visible_at_best_position"] == 1
    assert [entry["labels_visible"] for entry in report["positions"]] == [
        ["malicious"],
        ["benign"],
    ]


def test_a_response_without_logprobs_is_not_read_as_a_pass() -> None:
    report = probe.evaluate({"choices": [{"message": {"content": "benign"}}]})

    assert report["usable"] is False
    assert report["fallback_reason"] == "verdict_token_not_found"
    assert report["positions"] == []


def test_probe_asks_for_alternatives_at_every_position() -> None:
    payload = probe.build_payload("some-model")

    assert payload["logprobs"] is True
    assert payload["top_logprobs"] == probe.TOP_LOGPROBS
    assert payload["temperature"] == 0.0


def test_alternative_count_reaches_the_deepest_label_rank_seen() -> None:
    """The probe must ask for enough alternatives to answer its own question.

    Some models rank label variants deep in the alternatives, so a small count makes the
    probe report `candidate_tokens_incomplete` for a model whose labels are in fact all
    reachable -- the constant was the finding, not the tokenizer. Pinned so lowering it
    fails here rather than after a full cycle returns a column of `unavailable` scores.
    """

    assert probe.TOP_LOGPROBS >= 12
