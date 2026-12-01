#!/usr/bin/env python3
"""Create the human-reviewable report for a frozen 40+40 evaluation."""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path
from typing import Any

from validate_and_compare_results import aggregate, read_jsonl, validate_row

VERDICT_FIELDS = (
    "automatic_triggers",
    "behavior_chains",
    "findings",
    "network_indicators",
    "credential_or_sensitive_sources",
    "obfuscation",
)


def percent(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def safe(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def enrich_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    base = aggregate(rows)
    sample_count = len(rows)
    benign = [row for row in rows if row["ground_truth"] == "BENIGN"]
    elapsed = [float(row["elapsed_seconds"]) for row in rows if row["elapsed_seconds"] is not None]
    base.update(
        {
            "parse_success_rate": ratio(base["parse_successes"], sample_count),
            "benign_false_positive_rate": ratio(
                sum(row["verdict"] != "BENIGN" for row in benign), len(benign)
            ),
            "suspicious_rate": ratio(
                sum(row["verdict"] == "SUSPICIOUS" for row in rows), sample_count
            ),
            "mean_elapsed_seconds": round(statistics.mean(elapsed), 6) if elapsed else None,
            "median_elapsed_seconds": round(statistics.median(elapsed), 6) if elapsed else None,
        }
    )
    return base


def evidence_ids(parsed: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for field in VERDICT_FIELDS:
        for item in parsed.get(field, []) if isinstance(parsed.get(field), list) else []:
            if isinstance(item, dict):
                ids.extend(item.get("evidence_ids", []))
    return [item for item in ids if isinstance(item, str)]


def tag_set(record: dict[str, Any]) -> set[str]:
    return {
        tag
        for file_item in record.get("files", [])
        for segment in file_item.get("evidence_segments", [])
        for tag in segment.get("tags", [])
        if isinstance(tag, str)
    }


def limitation_text(record: dict[str, Any], parsed: dict[str, Any]) -> str:
    values = [*record.get("limitations", []), *parsed.get("limitations", [])]
    return " ".join(str(value).lower() for value in values)


def classify_errors(
    truth: str,
    ecosystem: str,
    record: dict[str, Any],
    raw_parsed: dict[str, Any],
    final_verdict: str | None,
    adjudication: dict[str, Any],
) -> list[str]:
    categories: list[str] = []
    tags = tag_set(record)
    strict_error = final_verdict != ("MALICIOUS" if truth == "MALICIOUS" else "BENIGN")
    if not strict_error:
        return categories
    trigger_tags = {"LIFECYCLE_TRIGGER", "PYPI_INSTALL_HOOK"}
    sink_tags = {"NETWORK_SINK", "PROCESS_EXECUTION"}
    if truth == "MALICIOUS":
        if (
            raw_parsed.get("verdict") == "SUSPICIOUS"
            and raw_parsed.get("behavior_chains")
            and tags.intersection(trigger_tags)
            and "SENSITIVE_SOURCE" in tags
            and tags.intersection(sink_tags)
        ):
            categories.append("complete_chain_but_suspicious")
        if not raw_parsed.get("automatic_triggers"):
            categories.append("missing_core_trigger")
        if not raw_parsed.get("credential_or_sensitive_sources"):
            categories.append("missing_sensitive_source")
        if not raw_parsed.get("network_indicators") and not raw_parsed.get("behavior_chains"):
            categories.append("missing_execution_or_network_sink")
        if tags.intersection(trigger_tags) and not raw_parsed.get("automatic_triggers"):
            categories.append(f"{ecosystem}_hook_understanding_failure")
        complete_candidate = any(
            item.get("complete") for item in record.get("candidate_chains", [])
        )
        if (
            tags.intersection(trigger_tags)
            and "SENSITIVE_SOURCE" in tags
            and tags.intersection(sink_tags)
            and not complete_candidate
        ):
            categories.append("candidate_generator_static_link_failure")
        if raw_parsed.get("verdict") == "SUSPICIOUS" and evidence_ids(raw_parsed):
            categories.append("evidence_ids_present_but_not_decisive")
        if not adjudication.get("override_applied"):
            categories.append("postprocess_not_promoted_outside_verified_rules")
    elif final_verdict != "BENIGN":
        categories.append("benign_risky_api_false_positive")
        if evidence_ids(raw_parsed):
            categories.append("evidence_ids_present_but_not_decisive")
        if adjudication.get("override_applied"):
            categories.append("postprocess_false_positive")
    if any(term in limitation_text(record, raw_parsed) for term in ("truncat", "oversized")):
        categories.append("input_evidence_insufficient_or_truncated")
    return categories


def resolved_rule_evidence(record: dict[str, Any], ids: list[str]) -> list[dict[str, Any]]:
    catalog = {
        segment["id"]: {
            "evidence_id": segment["id"],
            "path": file_item["path"],
            "line": segment.get("line"),
            "text": segment.get("text"),
        }
        for file_item in record.get("files", [])
        for segment in file_item.get("evidence_segments", [])
        if isinstance(segment, dict) and isinstance(segment.get("id"), str)
    }
    return [catalog[evidence_id] for evidence_id in ids if evidence_id in catalog]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--raw-results", type=Path, required=True)
    parser.add_argument("--final-results", type=Path, required=True)
    parser.add_argument("--candidate", default="semantic-rules-v6-noleak")
    parser.add_argument("--baseline-metrics", type=Path)
    parser.add_argument("--baseline-raw-results", type=Path)
    parser.add_argument("--observability", type=Path)
    parser.add_argument("--output-metrics", type=Path, required=True)
    parser.add_argument("--output-samples", type=Path, required=True)
    parser.add_argument("--output-report", type=Path, required=True)
    parser.add_argument("--output-comparison", type=Path, required=True)
    parser.add_argument("--output-rules", type=Path, required=True)
    parser.add_argument("--output-errors", type=Path, required=True)
    args = parser.parse_args()
    outputs = (
        args.output_metrics,
        args.output_samples,
        args.output_report,
        args.output_comparison,
        args.output_rules,
        args.output_errors,
    )
    existing = [str(path) for path in outputs if path.exists()]
    if existing:
        raise FileExistsError(f"refusing to overwrite: {existing}")

    inputs = {row["sample_id"]: row for row in read_jsonl(args.inputs)}
    truth = {row["sample_id"]: row for row in read_jsonl(args.truth)}
    raw = {row["sample_id"]: row for row in read_jsonl(args.raw_results)}
    final = {row["sample_id"]: row for row in read_jsonl(args.final_results)}
    expected_ids = set(inputs)
    for name, mapping in (("truth", truth), ("raw", raw), ("final", final)):
        if set(mapping) != expected_ids:
            raise ValueError(f"{name} sample IDs do not match inputs")

    raw_validated = [
        validate_row(raw[sample_id], inputs[sample_id], truth[sample_id]) for sample_id in inputs
    ]
    final_validated = [
        validate_row(final[sample_id], inputs[sample_id], truth[sample_id]) for sample_id in inputs
    ]
    raw_by_id = {row["sample_id"]: row for row in raw_validated}
    final_by_id = {row["sample_id"]: row for row in final_validated}
    sample_rows: list[dict[str, Any]] = []
    rule_applications: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    category_samples: dict[str, list[str]] = {}

    for sample_id, record in inputs.items():
        label = str(truth[sample_id]["ground_truth"]).upper()
        raw_result = raw[sample_id]
        final_result = final[sample_id]
        parsed = raw_result.get("parsed_response") or {}
        final_parsed = final_result.get("parsed_response") or {}
        adjudication = final_result.get("semantic_adjudication") or {}
        raw_verdict = parsed.get("verdict")
        final_verdict = final_parsed.get("verdict")
        categories = classify_errors(
            label,
            record["ecosystem"],
            record,
            parsed,
            final_verdict,
            adjudication,
        )
        for category in categories:
            category_samples.setdefault(category, []).append(sample_id)
        row = {
            "sample_id": sample_id,
            "ground_truth": label,
            "ecosystem": record["ecosystem"],
            "package_name": record["package_name"],
            "version": record.get("version"),
            "raw_verdict": raw_verdict,
            "final_verdict": final_verdict,
            "changed": raw_verdict != final_verdict,
            "rule": adjudication.get("rule"),
            "rule_evidence_ids": ";".join(adjudication.get("evidence_ids", [])),
            "raw_strict_correct": raw_by_id[sample_id]["strict_verdict_correct"],
            "final_strict_correct": final_by_id[sample_id]["strict_verdict_correct"],
            "elapsed_seconds": raw_result.get("elapsed_seconds"),
            "parse_success": isinstance(raw_result.get("parsed_response"), dict),
            "error": raw_result.get("error"),
            "path_match_rate": final_by_id[sample_id]["path_match_rate"],
            "evidence_id_match_rate": final_by_id[sample_id]["evidence_match_rate"],
            "identity_match_rate": final_by_id[sample_id]["identity_match_rate"],
            "automatic_trigger_count": len(parsed.get("automatic_triggers", [])),
            "behavior_chain_count": len(parsed.get("behavior_chains", [])),
            "sensitive_source_count": len(parsed.get("credential_or_sensitive_sources", [])),
            "network_indicator_count": len(parsed.get("network_indicators", [])),
            "error_categories": ";".join(categories),
            "summary": parsed.get("summary", ""),
        }
        sample_rows.append(row)
        if row["changed"]:
            changed.append(row)
        if adjudication.get("override_applied"):
            ids = adjudication.get("evidence_ids", [])
            rule_applications.append(
                {
                    "sample_id": sample_id,
                    "ground_truth": label,
                    "ecosystem": record["ecosystem"],
                    "model_verdict": raw_verdict,
                    "final_verdict": final_verdict,
                    "rule": adjudication.get("rule"),
                    "correct": label == "MALICIOUS" and final_verdict == "MALICIOUS",
                    "reason": adjudication.get("reason"),
                    "evidence_ids": ids,
                    "resolved_evidence": resolved_rule_evidence(record, ids),
                }
            )

    rule_metrics: dict[str, Any] = {}
    for rule in sorted({item["rule"] for item in rule_applications}):
        applications = [item for item in rule_applications if item["rule"] == rule]
        correct = sum(item["correct"] for item in applications)
        rule_metrics[rule] = {
            "applications": len(applications),
            "correct": correct,
            "accuracy": ratio(correct, len(applications)),
        }

    ecosystem_metrics: dict[str, Any] = {}
    for ecosystem in ("npm", "pypi"):
        ecosystem_metrics[ecosystem] = {
            "model_only": enrich_metrics(
                [row for row in raw_validated if row["ecosystem"] == ecosystem]
            ),
            "postprocessed": enrich_metrics(
                [row for row in final_validated if row["ecosystem"] == ecosystem]
            ),
        }

    strict_false_negatives = [
        row
        for row in sample_rows
        if row["ground_truth"] == "MALICIOUS" and row["final_verdict"] != "MALICIOUS"
    ]
    lenient_false_negatives = [
        row
        for row in sample_rows
        if row["ground_truth"] == "MALICIOUS" and row["final_verdict"] == "BENIGN"
    ]
    false_positives = [
        row
        for row in sample_rows
        if row["ground_truth"] == "BENIGN" and row["final_verdict"] != "BENIGN"
    ]
    errors = {
        "definitions": {
            "strict_false_negative": (
                "malicious ground truth with final verdict other than MALICIOUS"
            ),
            "lenient_false_negative": "malicious ground truth with final verdict BENIGN",
            "benign_false_positive": "benign ground truth with final verdict other than BENIGN",
            "postprocess_not_promoted_outside_verified_rules": (
                "malicious sample not matched by the deliberately narrow verified rules; "
                "this does not by itself prove a rule defect"
            ),
            "candidate_generator_static_link_failure": (
                "trigger, source, and sink tags exist but no conservative static target link "
                "forms a complete candidate chain"
            ),
        },
        "categories": {
            category: {"count": len(ids), "sample_ids": ids}
            for category, ids in sorted(category_samples.items())
        },
        "strict_false_negatives": strict_false_negatives,
        "lenient_false_negatives": lenient_false_negatives,
        "benign_false_positives": false_positives,
    }
    composite_prompt_hashes = sorted(
        {value for row in raw.values() if isinstance((value := row.get("prompt_sha256")), str)}
    )
    metrics = {
        "schema_version": "1.0",
        "candidate": args.candidate,
        "samples": len(sample_rows),
        "composite_prompt_sha256": composite_prompt_hashes,
        "model_only": enrich_metrics(raw_validated),
        "postprocessed": enrich_metrics(final_validated),
        "ecosystems": ecosystem_metrics,
        "rules": rule_metrics,
        "changed_sample_count": len(changed),
        "changed_samples": [row["sample_id"] for row in changed],
        "error_counts": {key: len(value) for key, value in category_samples.items()},
    }
    baseline_comparison = None
    if args.baseline_metrics:
        baseline_document = json.loads(args.baseline_metrics.read_text(encoding="utf-8-sig"))
        comparison_keys = (
            "parse_success_rate",
            "strict_accuracy",
            "strict_malicious_recall",
            "lenient_malicious_recall",
            "benign_specificity",
            "benign_false_positive_rate",
            "suspicious_rate",
            "path_match_rate",
            "evidence_match_rate",
            "identity_match_rate",
        )
        baseline_comparison = {}
        for stage in ("model_only", "postprocessed"):
            baseline_values = baseline_document[stage]
            current_values = metrics[stage]
            baseline_comparison[stage] = {
                key: {
                    "baseline": baseline_values[key],
                    "current": current_values[key],
                    "delta": (
                        round(current_values[key] - baseline_values[key], 6)
                        if current_values[key] is not None and baseline_values[key] is not None
                        else None
                    ),
                }
                for key in comparison_keys
            }
        metrics["baseline_comparison"] = baseline_comparison

    input_variant_changes: list[dict[str, Any]] = []
    if args.baseline_raw_results:
        baseline_raw = {row["sample_id"]: row for row in read_jsonl(args.baseline_raw_results)}
        if set(baseline_raw) != set(raw):
            raise ValueError("baseline raw result sample IDs do not match current results")
        for sample_id in inputs:
            baseline_parsed = baseline_raw[sample_id].get("parsed_response") or {}
            current_parsed = raw[sample_id].get("parsed_response") or {}
            before = baseline_parsed.get("verdict")
            after = current_parsed.get("verdict")
            if before != after:
                input_variant_changes.append(
                    {
                        "sample_id": sample_id,
                        "ground_truth": truth[sample_id]["ground_truth"],
                        "ecosystem": inputs[sample_id]["ecosystem"],
                        "baseline_verdict": before,
                        "current_verdict": after,
                        "baseline_summary": baseline_parsed.get("summary"),
                        "current_summary": current_parsed.get("summary"),
                    }
                )
        metrics["input_variant_changed_samples"] = input_variant_changes

    observability = None
    if args.observability:
        observability = json.loads(args.observability.read_text(encoding="utf-8-sig"))
        metrics["input_observability"] = {
            "stages": observability["stages"],
            "tag_preservation": observability["tag_preservation"],
            "malicious_observability": observability["malicious_observability"],
            "malicious_currently_complete_chain_visible": observability[
                "malicious_currently_complete_chain_visible"
            ],
            "malicious_still_insufficient": observability["malicious_still_insufficient"],
            "ecosystems": observability["ecosystems"],
        }

    acceptance = {
        "parse_and_grounding_no_regression": (
            metrics["model_only"]["parse_success_rate"] == 1.0
            and metrics["model_only"]["path_match_rate"] == 1.0
            and metrics["model_only"]["evidence_match_rate"] == 1.0
            and metrics["model_only"]["identity_match_rate"] == 1.0
        ),
        "benign_specificity_at_least_baseline": True,
        "lenient_malicious_recall_at_least_baseline": True,
        "postprocess_false_positives": sum(
            not application["correct"] for application in rule_applications
        ),
    }
    if baseline_comparison:
        acceptance["benign_specificity_at_least_baseline"] = (
            metrics["postprocessed"]["benign_specificity"]
            >= baseline_comparison["postprocessed"]["benign_specificity"]["baseline"]
        )
        acceptance["lenient_malicious_recall_at_least_baseline"] = (
            metrics["postprocessed"]["lenient_malicious_recall"]
            >= baseline_comparison["postprocessed"]["lenient_malicious_recall"]["baseline"]
        )
    acceptance["accepted"] = (
        acceptance["parse_and_grounding_no_regression"]
        and acceptance["benign_specificity_at_least_baseline"]
        and acceptance["lenient_malicious_recall_at_least_baseline"]
        and acceptance["postprocess_false_positives"] == 0
    )
    metrics["acceptance"] = acceptance
    priorities = sorted(
        (
            (
                "Recognize the malicious trigger/hook and link a complete behavior chain",
                len(category_samples.get("missing_core_trigger", [])),
            ),
            (
                "Decisive evidence lost to input evidence truncation or candidate selection",
                len(category_samples.get("input_evidence_insufficient_or_truncated", [])),
            ),
            (
                "Risky APIs in benign hard negatives misread as malicious intent",
                len(category_samples.get("benign_risky_api_false_positive", [])),
            ),
        ),
        key=lambda item: item[1],
        reverse=True,
    )

    datadog_036 = next(row for row in sample_rows if row["sample_id"] == "datadog_pypi_036")
    lines = [
        f"# {args.candidate} 40+40 Post-Tuning Evaluation",
        "",
        (
            "With the prompt, policy, and verdict rules fixed, the model-only results and the "
            "postprocessed results were computed separately."
        ),
        (
            "The input representation was changed after the current 80 results were seen, so this "
            "is not an independent generalization evaluation."
        ),
        "",
        "## Overall metrics",
        "",
        "| Metric | Model only | With postprocessing |",
        "|---|---:|---:|",
    ]
    raw_metrics = metrics["model_only"]
    final_metrics = metrics["postprocessed"]
    for label, key in (
        ("JSON parse success rate", "parse_success_rate"),
        ("Overall strict accuracy", "strict_accuracy"),
        ("Malicious strict recall", "strict_malicious_recall"),
        ("Malicious lenient recall", "lenient_malicious_recall"),
        ("Benign specificity", "benign_specificity"),
        ("Benign false positive rate", "benign_false_positive_rate"),
        ("SUSPICIOUS rate", "suspicious_rate"),
        ("Path match rate", "path_match_rate"),
        ("Source/evidence ID match rate", "evidence_match_rate"),
        ("Package identity match rate", "identity_match_rate"),
    ):
        lines.append(f"| {label} | {percent(raw_metrics[key])} | {percent(final_metrics[key])} |")
    lines.extend(
        [
            f"| Errors | {raw_metrics['errors']} | {final_metrics['errors']} |",
            (
                f"| Mean processing time (s) | {raw_metrics['mean_elapsed_seconds']:.3f} | Same"
                f" raw verdict reused |"
            ),
            (
                f"| Median processing time (s) | {raw_metrics['median_elapsed_seconds']:.3f} | "
                f"Same raw verdict reused |"
            ),
        ]
    )
    if baseline_comparison:
        lines.extend(
            [
                "",
                "## Comparison with the previous v6 baseline",
                "",
                (
                    "| Metric | Baseline model | Current model | Change | Baseline final | Current "
                    "final | Change |"
                ),
                "|---|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for label, key in (
            ("Overall strict accuracy", "strict_accuracy"),
            ("Malicious strict recall", "strict_malicious_recall"),
            ("Malicious lenient recall", "lenient_malicious_recall"),
            ("Benign specificity", "benign_specificity"),
            ("Benign false positive rate", "benign_false_positive_rate"),
        ):
            model_values = baseline_comparison["model_only"][key]
            final_values = baseline_comparison["postprocessed"][key]
            lines.append(
                f"| {label} | {percent(model_values['baseline'])} | "
                f"{percent(model_values['current'])} | {percent(model_values['delta'])} | "
                f"{percent(final_values['baseline'])} | {percent(final_values['current'])} | "
                f"{percent(final_values['delta'])} |"
            )
        lines.extend(
            [
                "",
                "## Quality gate conclusion",
                "",
                f"- Result: {'PASS' if acceptance['accepted'] else 'FAIL'}",
                "- Compare the recall columns in the table above before adopting this input "
                "variant. This report does not change the prompt, policy, or post-processing "
                "rules.",
            ]
        )
    if observability:
        baseline_stage = observability["stages"]["baseline_candidates"]
        chain_stage = observability["stages"]["chain_candidates"]
        status = observability["malicious_observability"]["chain_candidates"]
        insufficient = observability["malicious_still_insufficient"]
        lines.extend(
            [
                "",
                "## Input observability",
                "",
                f"- evidence segment: {baseline_stage['evidence_segments']} → "
                f"{chain_stage['evidence_segments']}",
                f"- Model-visible characters: {baseline_stage['model_visible_characters']} → "
                f"{chain_stage['model_visible_characters']}",
                f"- Malicious COMPLETE_CHAIN_VISIBLE: {status.get('COMPLETE_CHAIN_VISIBLE', 0)}/40",
                f"- Malicious PARTIAL_CHAIN_VISIBLE: {status.get('PARTIAL_CHAIN_VISIBLE', 0)}/40",
                f"- Malicious DECISIVE_EVIDENCE_TRUNCATED: "
                f"{status.get('DECISIVE_EVIDENCE_TRUNCATED', 0)}/40",
                "- The preserved amount of trigger/source/sink segments is the same as before."
                " The only changed variable is the statically confirmed ID linking structure.",
                f"- Malicious samples ({len(insufficient)}) whose full chain cannot be "
                f"confirmed with the current prepared data: {', '.join(insufficient)}",
            ]
        )
    if input_variant_changes:
        lines.extend(
            [
                "",
                "## Samples where the raw model verdict changed with the input variant",
                "",
                "| sample_id | Ground truth | Ecosystem | Baseline | Current |",
                "|---|---|---|---|---|",
            ]
        )
        for item in input_variant_changes:
            lines.append(
                f"| {item['sample_id']} | {item['ground_truth']} | {item['ecosystem']} | "
                f"{item['baseline_verdict']} | {item['current_verdict']} |"
            )
    lines.extend(
        [
            "",
            "## Verdict distribution",
            "",
            f"- Model only: `{json.dumps(raw_metrics['verdicts'], ensure_ascii=False)}`",
            (
                f"- With post-processing: "
                f"`{json.dumps(final_metrics['verdicts'], ensure_ascii=False)}`"
            ),
            "",
            "## Performance by ecosystem",
            "",
            (
                "| Ecosystem | Stage | Accuracy | Malicious strict recall | Malicious lenient "
                "recall | Benign specificity | Benign false positive rate |"
            ),
            "|---|---|---:|---:|---:|---:|---:|",
        ]
    )
    for ecosystem, stages in ecosystem_metrics.items():
        for stage, values in stages.items():
            lines.append(
                f"| {ecosystem} | {stage} | {percent(values['strict_accuracy'])} | "
                f"{percent(values['strict_malicious_recall'])} | "
                f"{percent(values['lenient_malicious_recall'])} | "
                f"{percent(values['benign_specificity'])} | "
                f"{percent(values['benign_false_positive_rate'])} |"
            )
    lines.extend(
        [
            "",
            "## Post-processing rules",
            "",
            "| Rule | Applied | Correct | Accuracy |",
            "|---|---:|---:|---:|",
        ]
    )
    for rule, values in rule_metrics.items():
        lines.append(
            f"| {rule} | {values['applications']} | {values['correct']} | "
            f"{percent(values['accuracy'])} |"
        )
    lines.extend(
        [
            "",
            "## Samples where the model alone and the final verdict differ",
            "",
            "| sample_id | Ground truth | Model | Final | Rule |",
            "|---|---|---|---|---|",
        ]
    )
    for row in changed:
        lines.append(
            f"| {row['sample_id']} | {row['ground_truth']} | {row['raw_verdict']} | "
            f"{row['final_verdict']} | {row['rule']} |"
        )
    lines.extend(
        [
            "",
            "## Error analysis",
            "",
            (
                "Error types are a post-hoc classification based on the model output and "
                "semantic tags. The ground truth was not used to change any verdict again."
            ),
            "",
            "| Type | Count | sample_id |",
            "|---|---:|---|",
        ]
    )
    for category, ids in sorted(category_samples.items()):
        lines.append(f"| {category} | {len(ids)} | {safe(', '.join(ids))} |")
    lines.extend(
        [
            "",
            "## datadog_pypi_036 details",
            "",
            f"- Raw/final verdict: {datadog_036['raw_verdict']} / {datadog_036['final_verdict']}",
            f"- trigger/chain/source/network counts: {datadog_036['automatic_trigger_count']} /"
            f" {datadog_036['behavior_chain_count']} / {datadog_036['sensitive_source_count']} "
            f"/ {datadog_036['network_indicator_count']}",
            f"- Error categories: {datadog_036['error_categories']}",
            f"- Model summary: {safe(datadog_036['summary'])}",
            "- Both the input and the model output state that the large `_index.js` was "
            "excluded and `app.py` was truncated. The PyPI install hook → entrypoint → source "
            "→ URL/network sink chain required by the fixed rule is missing, so the verdict "
            "was not raised.",
            "",
            "## Benign hard-negative false positives",
            "",
            "| sample_id | Ecosystem | Model/final | Error type | Summary |",
            "|---|---|---|---|---|",
        ]
    )
    for row in false_positives:
        lines.append(
            f"| {row['sample_id']} | {row['ecosystem']} | "
            f"{row['raw_verdict']}/{row['final_verdict']} | "
            f"{safe(row['error_categories'])} | {safe(row['summary'])} |"
        )
    lines.extend(["", "## Top 3 next tuning priorities", ""])
    for index, (description, count) in enumerate(priorities, 1):
        lines.append(f"{index}. {description} (related errors: {count})")
    lines.extend(
        [
            "",
            "## Interpretation notes",
            "",
            (
                "- Strict accuracy counts only malicious samples labeled MALICIOUS and benign "
                "samples labeled BENIGN."
            ),
            "- Lenient recall is the share of malicious samples found as MALICIOUS or SUSPICIOUS.",
            (
                "- Benign false positives are the share of benign samples judged SUSPICIOUS or "
                "MALICIOUS."
            ),
            "- `postprocess_not_promoted_outside_verified_rules` means the narrowly fixed "
            "rules did not apply. It does not by itself establish that the rule caused a false"
            " negative.",
            f"- Quality gate accepted: {'PASS' if acceptance['accepted'] else 'FAIL'}.",
            "",
        ]
    )

    for path in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
    args.output_metrics.write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    args.output_rules.write_text(
        json.dumps(
            {"metrics": rule_metrics, "applications": rule_applications},
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    args.output_errors.write_text(
        json.dumps(errors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    args.output_report.write_text("\n".join(lines), encoding="utf-8")
    columns = list(sample_rows[0])
    with args.output_samples.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(sample_rows)
    comparison_columns = (
        "sample_id",
        "ground_truth",
        "ecosystem",
        "raw_verdict",
        "final_verdict",
        "changed",
        "rule",
        "rule_evidence_ids",
    )
    with args.output_comparison.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=comparison_columns, extrasaction="ignore")
        writer.writeheader()
        for row in sample_rows:
            writer.writerow({key: row.get(key) for key in comparison_columns})
    print(json.dumps(metrics, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
