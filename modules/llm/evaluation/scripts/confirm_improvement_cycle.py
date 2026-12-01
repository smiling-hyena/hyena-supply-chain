#!/usr/bin/env python3
"""Confirm verdict, rule, and decisive evidence consistency across two runs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def read_jsonl(path: Path) -> dict[str, dict]:
    return {
        row["sample_id"]: row
        for row in (
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, action="append", required=True)
    parser.add_argument("--gate", type=Path, action="append", required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-markdown", type=Path, required=True)
    args = parser.parse_args()
    if len(args.run) != 2 or len(args.gate) != 2:
        raise ValueError("exactly two confirmation runs and gate files are required")
    for output in (args.output_json, args.output_markdown):
        if output.exists():
            raise FileExistsError(f"refusing to overwrite: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
    runs = [read_jsonl(path) for path in args.run]
    gates = [json.loads(path.read_text(encoding="utf-8")) for path in args.gate]
    sample_ids = sorted(set(runs[0]) | set(runs[1]))
    rows = []
    for sample_id in sample_ids:
        first = runs[0].get(sample_id, {})
        second = runs[1].get(sample_id, {})
        first_parsed = first.get("parsed_response") or {}
        second_parsed = second.get("parsed_response") or {}
        first_adj = first.get("semantic_adjudication") or {}
        second_adj = second.get("semantic_adjudication") or {}
        rows.append(
            {
                "sample_id": sample_id,
                "run1_verdict": first_parsed.get("verdict"),
                "run2_verdict": second_parsed.get("verdict"),
                "verdict_match": first_parsed.get("verdict") == second_parsed.get("verdict"),
                "run1_rule": first_adj.get("rule"),
                "run2_rule": second_adj.get("rule"),
                "rule_match": first_adj.get("rule") == second_adj.get("rule"),
                "run1_evidence_ids": first_adj.get("evidence_ids", []),
                "run2_evidence_ids": second_adj.get("evidence_ids", []),
                "evidence_ids_match": first_adj.get("evidence_ids", [])
                == second_adj.get("evidence_ids", []),
            }
        )
    gates_passed = all(gate.get("status") == "PASS_PENDING_CONFIRMATION" for gate in gates)
    consistency_passed = all(
        row["verdict_match"] and row["rule_match"] and row["evidence_ids_match"] for row in rows
    )
    status = "CONFIRMED" if gates_passed and consistency_passed and len(rows) == 8 else "REJECTED"
    report = {
        "schema_version": "1.0",
        "status": status,
        "confirmation_runs": 2,
        "gates_passed": gates_passed,
        "consistent_samples": sum(
            row["verdict_match"] and row["rule_match"] and row["evidence_ids_match"] for row in rows
        ),
        "total_samples": len(rows),
        "samples": rows,
    }
    args.output_json.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Improvement cycle confirmation run",
        "",
        f"- Status: **{status}**",
        f"- Both runs passed the quality gate: {gates_passed}",
        (
            f"- Verdict, rule and decision evidence agreement: "
            f"{report['consistent_samples']}/{report['total_samples']}"
        ),
        "",
        "| Sample | Run 1 | Run 2 | Rule match | Decision evidence ID match |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['sample_id']} | {row['run1_verdict']} | {row['run2_verdict']} | "
            f"{row['rule_match']} | {row['evidence_ids_match']} |"
        )
    lines.append("")
    args.output_markdown.write_text("\n".join(lines), encoding="utf-8")
    print(
        json.dumps(
            {"status": status, "consistent_samples": report["consistent_samples"]},
            ensure_ascii=False,
        )
    )
    return 0 if status == "CONFIRMED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
