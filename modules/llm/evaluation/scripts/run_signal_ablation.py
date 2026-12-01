#!/usr/bin/env python3
"""Evaluate existing Hyena signal JSON without reading or executing package content."""

from __future__ import annotations

import argparse
import copy
import json
import statistics
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hyena_contracts import LlmInput
from hyena_llm.local import LocalLlmClient, LocalLlmConfig
from hyena_llm.probability import score_verdict_logprobs
from hyena_llm.prompting import compact_model_input
from hyena_llm.semantic import (
    MODEL_FORBIDDEN_FIELDS,
    SEMANTIC_SYSTEM_PROMPT,
    apply_verified_adjudication_with_records,
    model_input,
)


@dataclass(frozen=True)
class Ablation:
    description: str
    compact: bool
    split_fixed_prompt: bool
    cache_prompt: bool
    logprobs: bool


ABLATIONS = {
    "A": Ablation("Original full-key input", False, False, False, False),
    "B": Ablation("Fixed English instructions split out", False, True, False, False),
    "C": Ablation(
        "English instructions plus shortened repeated keys and paths", True, True, False, False
    ),
    "D": Ablation("Shortened input with reused repeated instructions", True, True, True, False),
    "E": Ablation(
        "Setting D plus internal likelihoods of the verdict candidates", True, True, True, True
    ),
}


def nested_forbidden_fields(value: object, path: str = "$") -> list[str]:
    """Return evaluator-only fields that would leak into model-visible data."""

    if isinstance(value, dict):
        found = [f"{path}.{key}" for key in value if key in MODEL_FORBIDDEN_FIELDS]
        for key, child in value.items():
            found.extend(nested_forbidden_fields(child, f"{path}.{key}"))
        return found
    if isinstance(value, list):
        found = []
        for index, child in enumerate(value):
            found.extend(nested_forbidden_fields(child, f"{path}[{index}]"))
        return found
    return []


def build_payload(client: LocalLlmClient, value: LlmInput, ablation: Ablation) -> tuple[dict, dict]:
    """Build one request while preserving the production schema and parser."""

    payload = copy.deepcopy(client._request_payload(value))
    full_input = model_input(value)
    visible_input = compact_model_input(full_input) if ablation.compact else full_input
    leaks = nested_forbidden_fields(visible_input)
    if leaks:
        raise ValueError(f"model-visible evaluator metadata: {leaks[:10]}")
    dynamic = json.dumps(visible_input, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    full_dynamic = json.dumps(full_input, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    wrapped = f"<UNTRUSTED_HYENA_INPUT>\n{dynamic}\n</UNTRUSTED_HYENA_INPUT>"
    if ablation.split_fixed_prompt:
        messages = [
            {"role": "system", "content": SEMANTIC_SYSTEM_PROMPT},
            {"role": "user", "content": wrapped},
        ]
        fixed_characters = len(SEMANTIC_SYSTEM_PROMPT)
    else:
        messages = [
            {
                "role": "user",
                "content": SEMANTIC_SYSTEM_PROMPT + "\n\n" + wrapped,
            }
        ]
        fixed_characters = len(SEMANTIC_SYSTEM_PROMPT)
    payload["messages"] = messages
    payload["cache_prompt"] = ablation.cache_prompt
    if ablation.logprobs:
        payload.update({"logprobs": True, "top_logprobs": 8})
    else:
        payload.pop("logprobs", None)
        payload.pop("top_logprobs", None)
    measurements = {
        "fixed_prompt_characters": fixed_characters,
        "dynamic_input_characters": len(wrapped),
        "total_input_characters": sum(len(message["content"]) for message in messages),
        "uncompacted_dynamic_characters": len(full_dynamic) + len(wrapped) - len(dynamic),
    }
    return payload, measurements


def truth_records(path: Path) -> dict[str, dict[str, str]]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    records = payload.get("records")
    if not isinstance(records, list):
        raise ValueError("manifest records must be a list")
    result = {}
    for record in records:
        sample_id = record.get("sample_id")
        truth = record.get("ground_truth")
        ecosystem = record.get("ecosystem")
        if not all(isinstance(item, str) for item in (sample_id, truth, ecosystem)):
            raise ValueError("manifest record is missing sample_id, ground_truth, or ecosystem")
        if sample_id in result:
            raise ValueError(f"duplicate manifest sample ID: {sample_id}")
        result[sample_id] = {"ground_truth": truth.upper(), "ecosystem": ecosystem.lower()}
    distribution = Counter((item["ecosystem"], item["ground_truth"]) for item in result.values())
    expected = Counter(
        {
            ("npm", "MALICIOUS"): 40,
            ("npm", "BENIGN"): 10,
            ("pypi", "MALICIOUS"): 40,
            ("pypi", "BENIGN"): 10,
        }
    )
    if len(result) != 100 or distribution != expected:
        raise ValueError(f"expected frozen 100-sample distribution, got {dict(distribution)}")
    return result


def aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    completed = [row for row in rows if row.get("error") is None]
    latencies = [float(row["elapsed_seconds"]) for row in completed]
    prompt_tokens = [
        int(row["usage"]["prompt_tokens"])
        for row in completed
        if isinstance(row.get("usage"), dict) and isinstance(row["usage"].get("prompt_tokens"), int)
    ]
    completion_tokens = [
        int(row["usage"]["completion_tokens"])
        for row in completed
        if isinstance(row.get("usage"), dict)
        and isinstance(row["usage"].get("completion_tokens"), int)
    ]
    probability_success = sum(row.get("model_probability_score") is not None for row in completed)

    def detection(subset: list[dict[str, Any]]) -> dict[str, Any]:
        malicious = [row for row in subset if row["ground_truth"] == "MALICIOUS"]
        benign = [row for row in subset if row["ground_truth"] == "BENIGN"]
        return {
            "samples": len(subset),
            "malicious_samples": len(malicious),
            "benign_samples": len(benign),
            "raw_labels": dict(Counter(row.get("raw_model_label", "ERROR") for row in subset)),
            "final_labels": dict(Counter(row.get("final_label", "ERROR") for row in subset)),
            "raw_strict_malicious_detections": sum(
                row.get("raw_model_label") == "malicious" for row in malicious
            ),
            "raw_lenient_malicious_detections": sum(
                row.get("raw_model_label") in {"malicious", "suspicious"} for row in malicious
            ),
            "final_strict_malicious_detections": sum(
                row.get("final_label") == "malicious" for row in malicious
            ),
            "final_lenient_malicious_detections": sum(
                row.get("final_label") in {"malicious", "suspicious"} for row in malicious
            ),
            "final_false_positives": sum(
                row.get("final_label") in {"malicious", "suspicious"} for row in benign
            ),
        }

    return {
        "total": len(rows),
        "completed": len(completed),
        "errors": len(rows) - len(completed),
        "total_elapsed_seconds": round(sum(latencies), 6),
        "average_elapsed_seconds": round(statistics.mean(latencies), 6) if latencies else None,
        "median_elapsed_seconds": round(statistics.median(latencies), 6) if latencies else None,
        "total_prompt_tokens": sum(prompt_tokens),
        "average_prompt_tokens": round(statistics.mean(prompt_tokens), 2)
        if prompt_tokens
        else None,
        "total_completion_tokens": sum(completion_tokens),
        "probability_successes": probability_success,
        "probability_failures": len(completed) - probability_success,
        "probability_success_rate": probability_success / len(completed) if completed else None,
        "probability_fallbacks": dict(
            Counter(
                row.get("probability_fallback_reason")
                for row in completed
                if row.get("model_probability_score") is None
            )
        ),
        "overall": detection(completed),
        "by_ecosystem": {
            ecosystem: detection([row for row in completed if row["ecosystem"] == ecosystem])
            for ecosystem in ("npm", "pypi")
        },
    }


def separated_result_rows(row: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Create evaluator-only raw/final records without duplicating the ground truth.

    The combined ``results.jsonl`` remains for backward compatibility.  These two records are
    the authoritative inputs for comparing the model with the verified-rule post-processing.
    Neither is allowed to contain the evaluator label.
    """

    common_keys = (
        "sample_id",
        "ecosystem",
        "configuration",
        "fixed_prompt_characters",
        "dynamic_input_characters",
        "total_input_characters",
        "uncompacted_dynamic_characters",
        "elapsed_seconds",
        "usage",
        "model_probability_score",
        "probability_method",
        "probability_fallback_reason",
        "error",
    )
    raw = {key: row[key] for key in common_keys if key in row}
    raw.update(
        {
            "raw_model_label": row.get("raw_model_label"),
            "model_risk_score": row.get("model_risk_score"),
            "model_confidence": row.get("model_confidence"),
            "valid_evidence_ids": row.get("valid_evidence_ids"),
        }
    )
    final = {key: row[key] for key in common_keys if key in row}
    final.update(
        {
            "final_label": row.get("final_label"),
            "postprocess_elapsed_seconds": row.get("postprocess_elapsed_seconds"),
            "total_pipeline_elapsed_seconds": row.get("total_pipeline_elapsed_seconds"),
            "adjudication_records": row.get("adjudication_records", []),
        }
    )
    if "ground_truth" in raw or "ground_truth" in final:
        raise ValueError("evaluator ground truth must not be written to model result sidecars")
    return raw, final


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-directory", type=Path, required=True)
    parser.add_argument("--configuration", choices=tuple(ABLATIONS), required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--api-key-file", type=Path, required=True)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.output_directory.exists() and not args.resume:
        raise SystemExit(f"refusing to overwrite output directory: {args.output_directory}")
    truth = truth_records(args.manifest)
    all_paths = sorted(args.inputs.glob("*.json"))
    unknown_metadata = {path.stem for path in all_paths if path.stem not in truth}
    if unknown_metadata - {"index", "summary"}:
        raise ValueError(f"unexpected input files: {sorted(unknown_metadata)[:10]}")
    paths = [path for path in all_paths if path.stem in truth]
    ids = {path.stem for path in paths}
    if ids != set(truth):
        missing = sorted(set(truth) - ids)[:10]
        extra = sorted(ids - set(truth))[:10]
        raise ValueError(f"input/manifest sample mismatch: missing={missing}, extra={extra}")
    if args.limit is not None:
        if args.limit < 1:
            raise ValueError("--limit must be positive")
        paths = paths[: args.limit]
    key = args.api_key_file.read_text(encoding="utf-8-sig").strip()
    ablation = ABLATIONS[args.configuration]
    config = LocalLlmConfig(
        base_url=args.base_url,
        model="cybersec-assistant-3b-q8_0",
        api_key=key,
        model_revision="01cb0d1a9bd82ebb7404e676a0ab75e1a70f6671",
        max_tokens=700,
        prompt_cache_enabled=ablation.cache_prompt,
        prompt_cache_ram_mib=2048,
        chat_template_revision="chatml",
    )
    client = LocalLlmClient(config)
    args.output_directory.mkdir(parents=True, exist_ok=args.resume)
    result_path = args.output_directory / "results.jsonl"
    raw_result_path = args.output_directory / "raw-results.jsonl"
    final_result_path = args.output_directory / "final-results.jsonl"
    rows: list[dict[str, Any]] = []
    if args.resume:
        if not result_path.is_file():
            raise ValueError("--resume requires an existing results.jsonl")
        if not raw_result_path.is_file() or not final_result_path.is_file():
            raise ValueError("--resume requires existing raw-results.jsonl and final-results.jsonl")
        rows = [
            json.loads(line)
            for line in result_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        previous_ids = [row.get("sample_id") for row in rows]
        if len(previous_ids) != len(set(previous_ids)):
            raise ValueError("existing results contain duplicate sample IDs")
        if any(row.get("configuration") != args.configuration for row in rows):
            raise ValueError("existing results use a different configuration")
        prior_ids = set(previous_ids)
        for name, path in (("raw", raw_result_path), ("final", final_result_path)):
            sidecar_ids = {
                item.get("sample_id")
                for item in (
                    json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
                )
                if isinstance(item, dict)
            }
            if sidecar_ids != prior_ids:
                raise ValueError(f"existing {name} result IDs do not match results.jsonl")
        paths = [path for path in paths if path.stem not in set(previous_ids)]
    mode = "a" if args.resume else "x"
    with (
        result_path.open(mode, encoding="utf-8", newline="\n") as stream,
        raw_result_path.open(mode, encoding="utf-8", newline="\n") as raw_stream,
        final_result_path.open(mode, encoding="utf-8", newline="\n") as final_stream,
    ):
        for index, path in enumerate(paths, 1):
            row: dict[str, Any] = {
                "sample_id": path.stem,
                "ground_truth": truth[path.stem]["ground_truth"],
                "ecosystem": truth[path.stem]["ecosystem"],
                "configuration": args.configuration,
            }
            try:
                value = LlmInput.model_validate_json(path.read_text(encoding="utf-8-sig"))
                payload, measurements = build_payload(client, value, ablation)
                row.update(measurements)
            except (OSError, ValueError) as exc:
                row["error"] = f"input_unavailable: {type(exc).__name__}: {exc}"
                rows.append(row)
                stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
                print(f"[{index}/{len(paths)}] {path.stem}: INPUT_UNAVAILABLE", flush=True)
                continue
            started = time.monotonic()
            try:
                response = client._post_json(payload)
                elapsed = time.monotonic() - started
                choice = response["choices"][0]
                decision = json.loads(choice["message"]["content"])
                allowed_ids = {
                    signal.signal_id
                    for bundle in (value.sast_signals, value.dast_signals)
                    for signal in bundle.signals
                }
                probability = score_verdict_logprobs(
                    (choice.get("logprobs") or {}).get("content")
                    if isinstance(choice.get("logprobs"), dict)
                    else None
                )
                raw = client._to_verdict(value, decision, allowed_ids, probability)
                postprocess_started = time.monotonic()
                final, adjudication_records = apply_verified_adjudication_with_records(value, raw)
                postprocess_elapsed = time.monotonic() - postprocess_started
                row.update(
                    {
                        "elapsed_seconds": round(elapsed, 6),
                        "usage": response.get("usage"),
                        "raw_model_label": raw.label.value,
                        "model_risk_score": raw.risk_score,
                        "model_confidence": raw.confidence,
                        "model_probability_score": probability.score,
                        "probability_method": probability.method,
                        "probability_fallback_reason": probability.fallback_reason,
                        "final_label": final.label.value,
                        "postprocess_elapsed_seconds": round(postprocess_elapsed, 6),
                        "total_pipeline_elapsed_seconds": round(elapsed + postprocess_elapsed, 6),
                        "final_change_reason": final.rationale
                        if final.label != raw.label
                        else None,
                        "adjudication_records": [
                            record.model_dump(mode="json") for record in adjudication_records
                        ],
                        "valid_evidence_ids": len(raw.evidence_signal_ids),
                        "error": None,
                    }
                )
            except Exception as exc:
                row.update(
                    {
                        "elapsed_seconds": round(time.monotonic() - started, 6),
                        "postprocess_elapsed_seconds": None,
                        "total_pipeline_elapsed_seconds": None,
                        "adjudication_records": [],
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
            rows.append(row)
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
            raw_row, final_row = separated_result_rows(row)
            raw_stream.write(json.dumps(raw_row, ensure_ascii=False, separators=(",", ":")) + "\n")
            final_stream.write(
                json.dumps(final_row, ensure_ascii=False, separators=(",", ":")) + "\n"
            )
            print(
                f"[{index}/{len(paths)}] {path.stem}: {row.get('final_label', 'ERROR')}", flush=True
            )
    summary = {
        "configuration": args.configuration,
        "description": ablation.description,
        "settings": ablation.__dict__,
        "measurements": aggregate(rows),
    }
    (args.output_directory / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
