#!/usr/bin/env python3
"""Apply ordered quality gates to a static-analysis validation report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

NEXT_ACTIONS = {
    "format": (
        "Adjust the number of output items, the schema and the token limit to restore 100% JSON "
        "completion first."
    ),
    "grounding": "Force package identifiers and paths through a per-request JSON Schema enum.",
    "evidence": (
        "Stop free-form code copying and have the model select an evidence_id, so the "
        "evaluator fetches the real source text."
    ),
    "semantics": (
        "Use only verified evidence_id values to adjust the trigger rules and the "
        "MALICIOUS/SUSPICIOUS verdict boundary."
    ),
    "confirmation": (
        "Run a confirmation twice with the same settings and check that the verdict and evidence "
        "IDs repeat consistently."
    ),
}


def pct(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--validation", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--experiment-id", required=True)
    parser.add_argument("--hypothesis", default="")
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    args = parser.parse_args()
    for output in (args.output_json, args.output_markdown):
        if output.exists():
            raise FileExistsError(f"refusing to overwrite: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
    report = json.loads(args.validation.read_text(encoding="utf-8"))
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    metrics = report["current"]["aggregate"]
    targets = config["quality_gates"]
    parse_rate = metrics["parse_successes"] / metrics["samples"] if metrics["samples"] else 0.0
    gates = [
        {
            "name": "format",
            "label": "Format stability",
            "passed": parse_rate >= targets["parse_success_rate"]
            and metrics["errors"] <= targets["maximum_errors"],
            "actual": f"parse={pct(parse_rate)}, errors={metrics['errors']}",
            "target": (
                f"parse={pct(targets['parse_success_rate'])}, errors<={targets['maximum_errors']}"
            ),
        },
        {
            "name": "grounding",
            "label": "Fixed paths and identifiers",
            "passed": (
                metrics["path_match_rate"] == targets["path_match_rate"]
                and metrics["identity_match_rate"] == targets["identity_match_rate"]
            ),
            "actual": (
                f"path={pct(metrics['path_match_rate'])}, "
                f"identity={pct(metrics['identity_match_rate'])}"
            ),
            "target": (
                f"path={pct(targets['path_match_rate'])}, "
                f"identity={pct(targets['identity_match_rate'])}"
            ),
        },
        {
            "name": "evidence",
            "label": "Real source evidence",
            "passed": (
                metrics["evidence_match_rate"] is not None
                and metrics["evidence_match_rate"] >= targets["evidence_match_rate"]
            ),
            "actual": f"evidence={pct(metrics['evidence_match_rate'])}",
            "target": f"evidence>={pct(targets['evidence_match_rate'])}",
        },
        {
            "name": "semantics",
            "label": "Malicious/benign verdict",
            "passed": (
                metrics["strict_malicious_recall"] is not None
                and metrics["benign_specificity"] is not None
                and metrics["strict_malicious_recall"] >= targets["strict_malicious_recall"]
                and metrics["benign_specificity"] >= targets["benign_specificity"]
            ),
            "actual": (
                f"malicious={pct(metrics['strict_malicious_recall'])}, "
                f"benign={pct(metrics['benign_specificity'])}"
            ),
            "target": (
                f"malicious>={pct(targets['strict_malicious_recall'])}, "
                f"benign>={pct(targets['benign_specificity'])}"
            ),
        },
    ]
    first_failed = next((gate for gate in gates if not gate["passed"]), None)
    status = "PASS_PENDING_CONFIRMATION" if first_failed is None else "REJECTED"
    next_priority = "confirmation" if first_failed is None else first_failed["name"]
    decision = {
        "schema_version": "1.0",
        "experiment_id": args.experiment_id,
        "hypothesis": args.hypothesis,
        "status": status,
        "first_failed_gate": first_failed["name"] if first_failed else None,
        "next_priority": next_priority,
        "next_action": NEXT_ACTIONS[next_priority],
        "gates": gates,
        "metrics": metrics,
        "confirmation_runs_required": config["confirmation_runs_after_pass"]
        if first_failed is None
        else 0,
    }
    args.output_json.write_text(
        json.dumps(decision, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        f"# Improvement Cycle Verdict: {args.experiment_id}",
        "",
        f"- Status: **{status}**",
        f"- Hypothesis: {args.hypothesis or 'not recorded'}",
        f"- Next priority: **{next_priority}**",
        f"- Next action: {NEXT_ACTIONS[next_priority]}",
        "",
        "| Order | Quality gate | Result | Current | Target |",
        "|---:|---|---|---|---|",
    ]
    for index, gate in enumerate(gates, 1):
        result = "PASS" if gate["passed"] else "FAIL"
        lines.append(
            f"| {index} | {gate['label']} | {result} | {gate['actual']} | {gate['target']} |"
        )
    lines.extend(
        [
            "",
            "If an earlier gate fails, do not tune the prompt toward a later gate. Change only"
            " the first failure cause in each iteration.",
            "",
        ]
    )
    args.output_markdown.write_text("\n".join(lines), encoding="utf-8")
    print(
        json.dumps(
            {
                "experiment_id": args.experiment_id,
                "status": status,
                "first_failed_gate": decision["first_failed_gate"],
                "next_priority": next_priority,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
