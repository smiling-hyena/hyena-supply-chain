"""Ask a model server whether the three verdict labels are visible at one token position.

``score_verdict_logprobs`` produces a probability only when ``benign``, ``suspicious``
and ``malicious`` all appear among the alternatives at a single token position. That is
a property of the tokenizer, not of the prompt: a model whose vocabulary splits the
labels differently returns ``unavailable`` for every sample, and every rule that reads
the probability -- the low-probability benign threshold among them -- stops firing.
The failure is quiet in the sense that nothing errors; it shows up only as a column of
``unavailable`` scores after a full cycle has been paid for.

So this is the first thing to run against a new model, before any cycle. It sends one
synthetic prompt, reads the alternatives at each position, and says which labels were
visible where.

    HYENA_LLM_BASE_URL=... HYENA_LLM_API_KEY=... \
        uv run python scripts/check_verdict_logprobs.py --model <name>

What it does not cover: the real prompt constrains decoding with a JSON schema,
which fixes where the verdict token lands. This probe asks for the bare label, so it
answers the tokenizer question only. A model that passes here can still need the schema
path checked once a real cycle starts.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_llm.local import TOP_LOGPROBS, USER_AGENT, LocalLlmConfig  # noqa: E402
from hyena_llm.probability import (  # noqa: E402
    _ALIASES,
    _normalized_token,
    score_verdict_logprobs,
)

LABELS = ("benign", "suspicious", "malicious")

# Synthetic, and deliberately dull: the probe is about the tokenizer, so the prompt
# must not be interesting enough for the answer to matter.
PROBE_MESSAGES = [
    {
        "role": "system",
        "content": (
            "You classify software packages. Answer with exactly one word, "
            "one of: benign, suspicious, malicious."
        ),
    },
    {
        "role": "user",
        "content": "A package whose only file prints the string 'hello'. One word:",
    },
]


def build_payload(model: str) -> dict[str, Any]:
    """The smallest request that still asks for alternatives at every position."""

    return {
        "model": model,
        "messages": PROBE_MESSAGES,
        "temperature": 0.0,
        "max_tokens": 8,
        "stream": False,
        "logprobs": True,
        "top_logprobs": TOP_LOGPROBS,
    }


def request_logprobs(config: LocalLlmConfig, payload: dict[str, Any]) -> dict[str, Any]:
    # Same agent the run's own client sends: a hosted pod's proxy may refuse the default
    # urllib one, so checking with a different agent than the run uses proves nothing.
    headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
    if config.api_key:
        headers["Authorization"] = f"Bearer {config.api_key}"
    request = urllib.request.Request(
        config.normalized_base_url + "/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=config.timeout_seconds) as response:
        result = json.load(response)
    if not isinstance(result, dict):
        raise RuntimeError("model server response must be a JSON object")
    return result


def _content(response: dict[str, Any]) -> list[Any]:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        return []
    logprobs = choices[0].get("logprobs") if isinstance(choices[0], dict) else None
    content = logprobs.get("content") if isinstance(logprobs, dict) else None
    return content if isinstance(content, list) else []


def describe_positions(content: list[Any]) -> list[dict[str, Any]]:
    """Which labels each position could have produced, in the scorer's own terms.

    Reported per position rather than as one verdict because the two failures need
    different fixes: labels spread across positions is a prompt-shape problem, labels
    that never appear at all is the tokenizer problem this probe exists for.
    """

    positions: list[dict[str, Any]] = []
    for index, token_info in enumerate(content):
        if not isinstance(token_info, dict):
            continue
        alternatives = token_info.get("top_logprobs")
        labels = set()
        if isinstance(alternatives, list):
            for alternative in alternatives:
                if not isinstance(alternative, dict):
                    continue
                label = _ALIASES.get(_normalized_token(alternative.get("token")))
                if label:
                    labels.add(label)
        positions.append(
            {
                "position": index,
                "token": str(token_info.get("token", "")),
                "labels_visible": sorted(labels),
            }
        )
    return positions


def evaluate(response: dict[str, Any]) -> dict[str, Any]:
    content = _content(response)
    score = score_verdict_logprobs(content)
    positions = describe_positions(content)
    best = max((len(entry["labels_visible"]) for entry in positions), default=0)
    return {
        "usable": score.score is not None,
        "method": score.method,
        "coverage": score.coverage,
        "fallback_reason": score.fallback_reason,
        "probabilities": score.probabilities,
        "labels_visible_at_best_position": best,
        "positions": positions,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default=None, help="model name to send; defaults to the config")
    parser.add_argument("--json", type=Path, default=None, help="write the report here")
    args = parser.parse_args(argv)

    config = LocalLlmConfig.from_env()
    if config is None:
        # The adapter treats a missing endpoint as "run without a model". Here that
        # would report a tokenizer verdict for a server nobody asked about.
        print(
            json.dumps(
                {"status": "not-configured", "reason": "HYENA_LLM_BASE_URL is not set"},
                ensure_ascii=False,
            )
        )
        return 2
    model = args.model or config.model
    try:
        response = request_logprobs(config, build_payload(model))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
        print(json.dumps({"status": "unreachable", "reason": str(error)}, ensure_ascii=False))
        return 2

    report = evaluate(response)
    report["model"] = model
    report["server_dialect"] = config.server_dialect
    report["base_url"] = config.normalized_base_url
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))

    if not report["usable"]:
        print(
            "This model cannot produce probability scores. The three labels do not appear "
            "together at one token position. Every rule that reads probabilities (including "
            "the low-probability benign threshold of 0.45) would never fire, so do not run a "
            "cycle in this state.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
