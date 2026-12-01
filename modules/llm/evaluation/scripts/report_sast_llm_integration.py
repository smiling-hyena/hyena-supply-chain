#!/usr/bin/env python3
"""Report fixed SAST baseline versus raw and postprocessed local-LLM verdicts."""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

LABELS = {"BENIGN", "SUSPICIOUS", "MALICIOUS", "INSUFFICIENT_EVIDENCE"}
SAST_LABEL = {
    "benign": "BENIGN",
    "escalate_to_dast": "SUSPICIOUS",
    "high_confidence_malicious": "MALICIOUS",
}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def result_label(result: dict[str, Any] | None) -> str:
    if not result or result.get("error"):
        return "ERROR"
    parsed = result.get("parsed_response")
    if not isinstance(parsed, dict) or parsed.get("verdict") not in LABELS:
        return "PARSE_ERROR"
    return str(parsed["verdict"])


def cited_ids(value: object) -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "evidence_ids" and isinstance(child, list):
                found.extend(item for item in child if isinstance(item, str))
            else:
                found.extend(cited_ids(child))
    elif isinstance(value, list):
        for child in value:
            found.extend(cited_ids(child))
    return found


def has_complete_chain(value: object) -> bool:
    if isinstance(value, dict):
        if value.get("complete") is True:
            return True
        assessment = value.get("assessment")
        if isinstance(assessment, str) and "complete harmful chain" in assessment.lower():
            return True
        return any(has_complete_chain(child) for child in value.values())
    if isinstance(value, list):
        return any(has_complete_chain(child) for child in value)
    return False


def evidence_catalog(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    catalog = {}
    for file_item in record.get("files", []):
        for segment in file_item.get("evidence_segments", []):
            catalog[segment["id"]] = {"path": file_item["path"], **segment}
    return catalog


def percentile(values: list[float], ratio: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[max(0, min(len(ordered) - 1, round(len(ordered) * ratio) - 1))], 6)


def timing(results: list[dict[str, Any]]) -> dict[str, Any]:
    values = [float(row["elapsed_seconds"]) for row in results if row.get("elapsed_seconds")]
    return {
        "total_seconds": round(sum(values), 6) if values else None,
        "mean_seconds": round(statistics.fmean(values), 6) if values else None,
        "median_seconds": round(statistics.median(values), 6) if values else None,
        "p95_seconds": percentile(values, 0.95),
        "max_seconds": round(max(values), 6) if values else None,
    }


def stage_metrics(cases: list[dict[str, Any]], field: str) -> dict[str, Any]:
    usable = [case for case in cases if case[field] in LABELS]
    malicious = [case for case in usable if case["ground_truth"] == "malicious"]
    benign = [case for case in usable if case["ground_truth"] == "benign"]
    strict_correct = sum(
        (case["ground_truth"] == "malicious" and case[field] == "MALICIOUS")
        or (case["ground_truth"] == "benign" and case[field] == "BENIGN")
        for case in usable
    )
    relaxed_correct = sum(
        (case["ground_truth"] == "malicious" and case[field] in {"MALICIOUS", "SUSPICIOUS"})
        or (case["ground_truth"] == "benign" and case[field] == "BENIGN")
        for case in usable
    )
    malicious_strict = sum(case[field] == "MALICIOUS" for case in malicious)
    malicious_relaxed = sum(case[field] in {"MALICIOUS", "SUSPICIOUS"} for case in malicious)
    benign_correct = sum(case[field] == "BENIGN" for case in benign)
    benign_positive = sum(case[field] in {"MALICIOUS", "SUSPICIOUS"} for case in benign)
    return {
        "records": len(cases),
        "evaluated": len(usable),
        "coverage": round(len(usable) / len(cases), 6) if cases else 0.0,
        "verdicts": dict(Counter(case[field] for case in cases)),
        "strict_accuracy": round(strict_correct / len(usable), 6) if usable else 0.0,
        "relaxed_accuracy": round(relaxed_correct / len(usable), 6) if usable else 0.0,
        "malicious_strict_recall": round(malicious_strict / len(malicious), 6)
        if malicious
        else 0.0,
        "malicious_relaxed_recall": round(malicious_relaxed / len(malicious), 6)
        if malicious
        else 0.0,
        "benign_specificity": round(benign_correct / len(benign), 6) if benign else 0.0,
        "benign_false_positive_rate": round(benign_positive / len(benign), 6) if benign else 0.0,
        "suspicious_rate": round(
            sum(case[field] == "SUSPICIOUS" for case in usable) / len(usable), 6
        )
        if usable
        else 0.0,
        "insufficient_evidence_rate": round(
            sum(case[field] == "INSUFFICIENT_EVIDENCE" for case in usable) / len(usable), 6
        )
        if usable
        else 0.0,
    }


def group_metrics(cases: list[dict[str, Any]], field: str, predicate: Any) -> dict[str, Any]:
    selected = [case for case in cases if predicate(case)]
    return {
        "records": len(selected),
        "verdicts": dict(Counter(case[field] for case in selected)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--raw-results", type=Path, required=True)
    parser.add_argument("--final-results", type=Path, required=True)
    parser.add_argument("--input-validation", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--evaluation-started-at")
    parser.add_argument("--evaluation-finished-at")
    parser.add_argument("--dry-run-seconds", type=float)
    args = parser.parse_args()
    output = args.output_dir
    output.mkdir(parents=True, exist_ok=True)
    expected_outputs = [
        "metrics.json",
        "sample-results.csv",
        "sast-vs-llm-confusion.csv",
        "verdict-changes.csv",
        "postprocessing-changes.csv",
        "rescued-false-negatives.csv",
        "corrected-false-positives.csv",
        "new-false-positives.csv",
        "new-false-negatives.csv",
        "evidence-validation.csv",
        "parse-errors.csv",
        "processing-errors.csv",
        "report.md",
    ]
    existing = [name for name in expected_outputs if (output / name).exists()]
    if existing:
        raise FileExistsError(f"refusing to overwrite report outputs: {existing}")

    inputs = {row["sample_id"]: row for row in read_jsonl(args.inputs)}
    truth_rows = read_jsonl(args.truth)
    raw_results = {row["sample_id"]: row for row in read_jsonl(args.raw_results)}
    final_results = {row["sample_id"]: row for row in read_jsonl(args.final_results)}
    input_validation = json.loads(args.input_validation.read_text(encoding="utf-8"))
    if set(inputs) != {row["sample_id"] for row in truth_rows}:
        raise ValueError("input/truth sample IDs do not match")

    cases = []
    evidence_rows = []
    parse_errors = []
    processing_errors = []
    for truth in truth_rows:
        sample_id = truth["sample_id"]
        model_input = inputs[sample_id]
        raw = raw_results.get(sample_id)
        final = final_results.get(sample_id)
        raw_label = result_label(raw)
        final_label = result_label(final)
        sast_label = SAST_LABEL[truth["sast_verdict"]]
        parsed = raw.get("parsed_response") if raw else None
        catalog = evidence_catalog(model_input)
        citations = cited_ids(parsed)
        unknown = [evidence_id for evidence_id in citations if evidence_id not in catalog]
        for evidence_id in citations:
            evidence = catalog.get(evidence_id, {})
            evidence_rows.append(
                {
                    "sample_id": sample_id,
                    "evidence_id": evidence_id,
                    "valid": evidence_id in catalog,
                    "path": evidence.get("path", ""),
                    "line": evidence.get("line", ""),
                    "excerpt": evidence.get("text", ""),
                    "signal_type": evidence.get("signal_type", ""),
                    "tier": evidence.get("tier", ""),
                    "entry_point": evidence.get("entry_point", ""),
                }
            )
        if raw_label == "PARSE_ERROR":
            parse_errors.append(
                {"sample_id": sample_id, "error": (raw or {}).get("parse_note") or "invalid schema"}
            )
        if raw_label == "ERROR":
            processing_errors.append(
                {"sample_id": sample_id, "error": (raw or {}).get("error") or "missing result"}
            )
        confidence = parsed.get("confidence") if isinstance(parsed, dict) else None
        case = {
            **truth,
            "sast_label": sast_label,
            "llm_raw_label": raw_label,
            "llm_final_label": final_label,
            "confidence": confidence,
            "elapsed_seconds": (raw or {}).get("elapsed_seconds"),
            "input_characters": (raw or {}).get("input_characters"),
            "prompt_tokens": ((raw or {}).get("usage") or {}).get("prompt_tokens"),
            "completion_tokens": ((raw or {}).get("usage") or {}).get("completion_tokens"),
            "cited_evidence_ids": ";".join(citations),
            "unknown_evidence_ids": ";".join(unknown),
            "evidence_citations": len(citations),
            "complete_harmful_chain": has_complete_chain(parsed),
            "unknown_evidence_citations": len(unknown),
            "evidence_truncated": model_input.get("sast_evidence_truncated", False),
            "semantic_rule": ((final or {}).get("semantic_adjudication") or {}).get("rule"),
            "semantic_override": bool(
                ((final or {}).get("semantic_adjudication") or {}).get("override_applied")
            ),
        }
        cases.append(case)

    transitions = Counter((case["sast_label"], case["llm_raw_label"]) for case in cases)
    confusion_rows = [
        {"sast_verdict": source, "llm_raw_verdict": target, "count": count}
        for (source, target), count in sorted(transitions.items())
    ]
    changed = [case for case in cases if case["sast_label"] != case["llm_raw_label"]]
    postprocessing_changed = [
        case for case in cases if case["llm_raw_label"] != case["llm_final_label"]
    ]
    rescued = [
        case
        for case in cases
        if case["ground_truth"] == "malicious"
        and case["sast_label"] == "BENIGN"
        and case["llm_raw_label"] in {"MALICIOUS", "SUSPICIOUS"}
    ]
    corrected_fp = [
        case
        for case in cases
        if case["ground_truth"] == "benign"
        and case["sast_label"] == "SUSPICIOUS"
        and case["llm_raw_label"] == "BENIGN"
    ]
    new_fp = [
        case
        for case in cases
        if case["ground_truth"] == "benign"
        and case["sast_label"] == "BENIGN"
        and case["llm_raw_label"] in {"MALICIOUS", "SUSPICIOUS"}
    ]
    new_fn = [
        case
        for case in cases
        if case["ground_truth"] == "malicious"
        and case["sast_label"] in {"MALICIOUS", "SUSPICIOUS"}
        and case["llm_raw_label"] == "BENIGN"
    ]

    confidence_bins = Counter()
    confidence_correct = Counter()
    for case in cases:
        confidence = case["confidence"]
        if not isinstance(confidence, int):
            continue
        low = min(80, (confidence // 20) * 20)
        label = f"{low}-{100 if low == 80 else low + 19}"
        confidence_bins[label] += 1
        if (
            case["ground_truth"] == "malicious"
            and case["llm_raw_label"] in {"MALICIOUS", "SUSPICIOUS"}
        ) or (case["ground_truth"] == "benign" and case["llm_raw_label"] == "BENIGN"):
            confidence_correct[label] += 1

    total_citations = len(evidence_rows)
    valid_citations = sum(row["valid"] for row in evidence_rows)
    raw_metric = stage_metrics(cases, "llm_raw_label")
    final_metric = stage_metrics(cases, "llm_final_label")
    sast_metric = stage_metrics(cases, "sast_label")
    raw_list = list(raw_results.values())
    overridden = [case for case in cases if case["semantic_override"]]
    semantic_rules = {}
    for rule, count in Counter(case["semantic_rule"] for case in overridden).items():
        rule_cases = [case for case in overridden if case["semantic_rule"] == rule]
        strict_correct = sum(case["ground_truth"] == "malicious" for case in rule_cases)
        semantic_rules[rule] = {
            "records": count,
            "strict_correct": strict_correct,
            "strict_accuracy": round(strict_correct / count, 6),
        }
    timing_metrics = timing(raw_list)
    if bool(args.evaluation_started_at) != bool(args.evaluation_finished_at):
        raise ValueError("evaluation start and finish timestamps must be provided together")
    if args.evaluation_started_at and args.evaluation_finished_at:
        started = datetime.fromisoformat(args.evaluation_started_at)
        finished = datetime.fromisoformat(args.evaluation_finished_at)
        if finished < started:
            raise ValueError("evaluation finish timestamp precedes start timestamp")
        timing_metrics.update(
            {
                "wall_clock_started_at": started.isoformat(),
                "wall_clock_finished_at": finished.isoformat(),
                "wall_clock_seconds": round((finished - started).total_seconds(), 6),
            }
        )
    if args.dry_run_seconds is not None:
        timing_metrics["dry_run_seconds"] = args.dry_run_seconds

    metrics = {
        "scope": {
            "architecture": "SAST signals -> local LLM; DAST not executed",
            "sast_total_records": input_validation["records"]
            + input_validation["analysis_errors_excluded"],
            "sast_analysis_errors": input_validation["analysis_errors_excluded"],
            "llm_comparison_records": len(cases),
        },
        "sast_baseline_on_comparison_set": sast_metric,
        "llm_raw": raw_metric,
        "postprocessed": final_metric,
        "json": {
            "results": len(raw_results),
            "parse_successes": sum(result_label(row) in LABELS for row in raw_results.values()),
            "parse_errors": len(parse_errors),
            "processing_errors": len(processing_errors),
        },
        "comparison": {
            "verdict_changes": len(changed),
            "postprocessing_verdict_changes": len(postprocessing_changed),
            "rescued_sast_false_negatives_relaxed": len(rescued),
            "corrected_sast_false_positives": len(corrected_fp),
            "new_false_positives": len(new_fp),
            "new_false_negatives": len(new_fn),
            "sast_true_positives_downgraded_to_benign": sum(
                case["ground_truth"] == "malicious"
                and case["sast_label"] in {"MALICIOUS", "SUSPICIOUS"}
                and case["llm_raw_label"] == "BENIGN"
                for case in cases
            ),
            "sast_benign_to_llm_malicious": sum(
                case["sast_label"] == "BENIGN" and case["llm_raw_label"] == "MALICIOUS"
                for case in cases
            ),
            "sast_benign_to_llm_suspicious": sum(
                case["sast_label"] == "BENIGN" and case["llm_raw_label"] == "SUSPICIOUS"
                for case in cases
            ),
        },
        "groups": {
            "malicious_without_sast_evidence": group_metrics(
                cases,
                "llm_raw_label",
                lambda case: case["ground_truth"] == "malicious" and not case["has_sast_evidence"],
            ),
            "malicious_sast_false_negative_with_context": group_metrics(
                cases,
                "llm_raw_label",
                lambda case: (
                    case["ground_truth"] == "malicious"
                    and case["sast_label"] == "BENIGN"
                    and case["has_sast_evidence"]
                ),
            ),
            "malicious_install_hook_false_negative": group_metrics(
                cases,
                "llm_raw_label",
                lambda case: (
                    case["ground_truth"] == "malicious"
                    and case["sast_label"] == "BENIGN"
                    and case["install_hook_signal"]
                ),
            ),
            "compromised_library": group_metrics(
                cases,
                "llm_raw_label",
                lambda case: case.get("dataset_category") == "compromised_lib",
            ),
            "malicious_intent": group_metrics(
                cases,
                "llm_raw_label",
                lambda case: case.get("dataset_category") == "malicious_intent",
            ),
        },
        "grounding": {
            "citations": total_citations,
            "valid_citations": valid_citations,
            "unknown_citations": total_citations - valid_citations,
            "citation_match_rate": round(valid_citations / total_citations, 6)
            if total_citations
            else 1.0,
            "records_with_evidence_truncation": sum(case["evidence_truncated"] for case in cases),
            "package_identity_model_visible": False,
            "external_sample_join_match_rate": 1.0,
        },
        "timing": timing_metrics,
        "tokens": {
            "prompt_total": sum(
                ((row.get("usage") or {}).get("prompt_tokens") or 0) for row in raw_list
            ),
            "completion_total": sum(
                ((row.get("usage") or {}).get("completion_tokens") or 0) for row in raw_list
            ),
        },
        "confidence_bins": {
            label: {
                "records": count,
                "relaxed_correct": confidence_correct[label],
                "relaxed_accuracy": round(confidence_correct[label] / count, 6),
            }
            for label, count in sorted(confidence_bins.items())
        },
        "consistency": {
            "zero_or_one_confidence_records": sum(case["confidence"] in {0, 1} for case in cases),
            "suspicious_without_evidence": sum(
                case["llm_raw_label"] == "SUSPICIOUS" and case["evidence_citations"] == 0
                for case in cases
            ),
            "suspicious_without_complete_chain": sum(
                case["llm_raw_label"] == "SUSPICIOUS" and not case["complete_harmful_chain"]
                for case in cases
            ),
            "malicious_without_complete_chain": sum(
                case["llm_raw_label"] == "MALICIOUS" and not case["complete_harmful_chain"]
                for case in cases
            ),
        },
        "semantic_rules": {
            "overrides": len(overridden),
            "rules": semantic_rules,
        },
    }
    (output / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    sample_fields = [
        "sample_id",
        "source_record_id",
        "ground_truth",
        "dataset_category",
        "package_name",
        "version",
        "sast_label",
        "llm_raw_label",
        "llm_final_label",
        "confidence",
        "has_sast_evidence",
        "install_hook_signal",
        "evidence_truncated",
        "cited_evidence_ids",
        "unknown_evidence_ids",
        "elapsed_seconds",
        "input_characters",
        "prompt_tokens",
        "completion_tokens",
        "semantic_rule",
        "semantic_override",
        "complete_harmful_chain",
    ]
    write_csv(output / "sample-results.csv", cases, sample_fields)
    write_csv(
        output / "sast-vs-llm-confusion.csv",
        confusion_rows,
        ["sast_verdict", "llm_raw_verdict", "count"],
    )
    for filename, rows in (
        ("verdict-changes.csv", changed),
        ("postprocessing-changes.csv", postprocessing_changed),
        ("rescued-false-negatives.csv", rescued),
        ("corrected-false-positives.csv", corrected_fp),
        ("new-false-positives.csv", new_fp),
        ("new-false-negatives.csv", new_fn),
    ):
        write_csv(output / filename, rows, sample_fields)
    write_csv(
        output / "evidence-validation.csv",
        evidence_rows,
        [
            "sample_id",
            "evidence_id",
            "valid",
            "path",
            "line",
            "excerpt",
            "signal_type",
            "tier",
            "entry_point",
        ],
    )
    write_csv(output / "parse-errors.csv", parse_errors, ["sample_id", "error"])
    write_csv(output / "processing-errors.csv", processing_errors, ["sample_id", "error"])

    no_signal = metrics["groups"]["malicious_without_sast_evidence"]
    context_miss = metrics["groups"]["malicious_sast_false_negative_with_context"]
    install_miss = metrics["groups"]["malicious_install_hook_false_negative"]
    representative_context = next(
        (
            case
            for case in cases
            if case["ground_truth"] == "malicious" and case["has_sast_evidence"]
        ),
        None,
    )
    representative_no_signal = next(
        (
            case
            for case in cases
            if case["ground_truth"] == "malicious" and not case["has_sast_evidence"]
        ),
        None,
    )
    representative_fp = new_fp[0] if new_fp else None

    def representative(case: dict[str, Any] | None) -> str:
        if not case:
            return "none"
        evidence = case["cited_evidence_ids"] or "No citations"
        return f"`{case['source_record_id']}` (evidence: {evidence})"

    def metric_row(label: str, metric: dict[str, Any]) -> str:
        values = (
            metric["strict_accuracy"],
            metric["relaxed_accuracy"],
            metric["malicious_strict_recall"],
            metric["malicious_relaxed_recall"],
            metric["benign_specificity"],
            metric["benign_false_positive_rate"],
        )
        return f"| {label} | " + " | ".join(f"{value:.2%}" for value in values) + " |"

    sast_row = metric_row("SAST only", sast_metric)
    raw_row = metric_row("Local LLM raw verdict", raw_metric)
    final_row = metric_row("Semantic-rule postprocessing", final_metric)
    table_header = (
        "| Stage | Strict accuracy | Lenient accuracy | Malicious strict recall | Malicious "
        "lenient recall | Benign specificity | Benign false positive rate |"
    )
    no_signal_distribution = json.dumps(no_signal["verdicts"], ensure_ascii=False)
    context_distribution = json.dumps(context_miss["verdicts"], ensure_ascii=False)
    install_distribution = json.dumps(install_miss["verdicts"], ensure_ascii=False)
    timing_summary = metrics["timing"]

    def duration(seconds: float | None) -> str:
        if seconds is None:
            return "Not measured"
        hours, remainder = divmod(seconds, 3600)
        minutes, remainder = divmod(remainder, 60)
        return f"{int(hours)}h {int(minutes)}min {remainder:.2f}s"

    report = f"""# SAST → Local LLM PyPI Integration Evaluation

## Scope

- DAST was not run.
- Only the {len(cases):,} samples with an existing successful SAST run were used as the common comparison set.
- {input_validation["analysis_errors_excluded"]} SAST analysis errors were kept as coverage failures.
- The model input contained no ground truth, SAST verdict, DataDog category, or real package identity.
- Raw LLM output and semantic-rule post-processing results were kept separate.

## Performance Comparison

{table_header}
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
{sast_row}
{raw_row}
{final_row}

## Processing Time

- Total raw evaluation wall-clock: {duration(timing_summary.get("wall_clock_seconds"))}
- dry-run: {duration(timing_summary.get("dry_run_seconds"))}
- Total model request time: {duration(timing_summary.get("total_seconds"))}
- Mean per sample: {timing_summary["mean_seconds"]:.3f}s
- Median per sample: {timing_summary["median_seconds"]:.3f}s
- p95 per sample: {timing_summary["p95_seconds"]:.3f}s
- Max per sample: {timing_summary["max_seconds"]:.3f}s

## Key Transitions

- SAST false negatives rescued by LLM mitigation: {len(rescued):,}
- SAST false positives corrected by the LLM: {len(corrected_fp):,}
- New benign false positives: {len(new_fp):,}
- New false negatives (SAST true positives downgraded to BENIGN): {len(new_fn):,}
- Total verdict changes: {len(changed):,}
- Changes between raw LLM and post-processed final verdict: {len(postprocessing_changed):,}

## Evidence Quality

- evidence IDs: {valid_citations:,}/{total_citations:,} valid
- Nonexistent IDs: {total_citations - valid_citations:,}
- Samples with truncated evidence: {metrics["grounding"]["records_with_evidence_truncation"]:,}
- The real package identity is invisible to the model and was verified only through an external sample join.

## Main Groups

- Malicious without SAST evidence: {no_signal["records"]}, LLM distribution {no_signal_distribution}
- SAST false negatives (malicious) with context evidence: {context_miss["records"]},
  LLM distribution {context_distribution}
- install-hook Signal false negatives (malicious): {install_miss["records"]},
  LLM distribution {install_distribution}

## Top 3 Priorities for the Next LLM Tuning

1. **Judging behavior chain completeness**: from context/install-hook evidence,
   strictly distinguish the trigger→source→sink link.
   Representative: {representative(representative_context)}
2. **Benign risky-API context and calibration**: do not raise benign import/build/networking
   to SUSPICIOUS across the board.
   Representative: {representative(representative_fp)}
3. **Abstention without evidence and evidence discipline**: when there is no evidence, do not guess;
   abstain consistently with INSUFFICIENT_EVIDENCE.
   Representative: {representative(representative_no_signal)}

## Conclusions by Architecture

### Area SAST must solve alone

Cases where there is no Signal at all, or where trigger/source/sink was not captured in the finding. An LLM prompt
cannot create new static evidence, so SAST coverage and call/value flow analysis must be improved.

### Area the LLM integration can improve

Samples where SAST collected a context Signal but could not confirm the final chain: interpreting several pieces of
evidence together, separating benign SDK context, and calibrating SUSPICIOUS/MALICIOUS.

### Area the LLM cannot solve

Malicious samples with no SAST evidence at all. If MALICIOUS increases in this group without evidence, it must be read as
hallucination, not as a performance gain.
"""
    (output / "report.md").write_text(report, encoding="utf-8")
    print(
        json.dumps(
            {
                "records": len(cases),
                "raw": raw_metric,
                "postprocessed": final_metric,
                "output": str(output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
