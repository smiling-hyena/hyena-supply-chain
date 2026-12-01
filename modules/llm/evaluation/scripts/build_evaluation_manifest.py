#!/usr/bin/env python3
"""Build a role-aware, hash-pinned evaluation manifest without exposing package content."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROLES = {"diagnostic", "tuning_dev", "fixed_pilot", "holdout", "final_validation"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line]


def parse_dataset(value: str) -> tuple[str, Path, Path]:
    parts = value.split("=", 1)
    if len(parts) != 2 or parts[0] not in ROLES:
        raise argparse.ArgumentTypeError("dataset must be ROLE=INPUTS_JSONL,TRUTH_JSONL")
    paths = parts[1].split(",", 1)
    if len(paths) != 2:
        raise argparse.ArgumentTypeError("dataset must include inputs and truth paths")
    return parts[0], Path(paths[0]), Path(paths[1])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", action="append", type=parse_dataset, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--input-variant", required=True)
    parser.add_argument("--prompt-version", required=True)
    parser.add_argument("--policy-version", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--model-revision")
    parser.add_argument("--settings-hash", required=True)
    parser.add_argument("--seal-holdout", action="store_true")
    parser.add_argument("--evaluation-started-at")
    parser.add_argument("--evaluation-finished-at")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite {args.output}")

    seen: dict[str, str] = {}
    datasets = []
    for role, inputs_path, truth_path in args.dataset:
        if role == "holdout" and not args.seal_holdout:
            raise ValueError("holdout requires --seal-holdout")
        input_rows, truth_rows = rows(inputs_path), rows(truth_path)
        input_ids = {str(row["sample_id"]) for row in input_rows}
        truth_ids = {str(row["sample_id"]) for row in truth_rows}
        if input_ids != truth_ids:
            raise ValueError(f"{role} input/truth sample IDs do not match")
        overlap = {sample_id: seen[sample_id] for sample_id in input_ids if sample_id in seen}
        if overlap:
            raise ValueError(f"dataset roles overlap: {overlap}")
        seen.update({sample_id: role for sample_id in input_ids})
        truth_counts: dict[str, int] = {}
        ecosystem_counts: dict[str, int] = {}
        for row in truth_rows:
            truth = str(row.get("ground_truth", "unknown"))
            ecosystem = str(row.get("ecosystem", "unknown"))
            truth_counts[truth] = truth_counts.get(truth, 0) + 1
            ecosystem_counts[ecosystem] = ecosystem_counts.get(ecosystem, 0) + 1
        id_hash = hashlib.sha256("\n".join(sorted(input_ids)).encode()).hexdigest()
        datasets.append(
            {
                "role": role,
                "sealed": role == "holdout",
                "records": len(input_ids),
                "ground_truth": truth_counts,
                "ecosystems": ecosystem_counts,
                "inputs_sha256": sha256(inputs_path),
                "truth_sha256": sha256(truth_path),
                "sample_ids_sha256": id_hash,
            }
        )
    timing: dict[str, object] = {}
    if bool(args.evaluation_started_at) != bool(args.evaluation_finished_at):
        raise ValueError("evaluation start and finish timestamps must be provided together")
    if args.evaluation_started_at and args.evaluation_finished_at:
        started = datetime.fromisoformat(args.evaluation_started_at)
        finished = datetime.fromisoformat(args.evaluation_finished_at)
        if finished < started:
            raise ValueError("evaluation finish timestamp precedes start timestamp")
        timing = {
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "wall_clock_seconds": (finished - started).total_seconds(),
        }
    manifest = {
        "schema_version": "1.0",
        "created_at": datetime.now(UTC).isoformat(),
        "input_variant": args.input_variant,
        "prompt_version": args.prompt_version,
        "policy_version": args.policy_version,
        "model": args.model,
        "model_revision": args.model_revision,
        "settings_hash": args.settings_hash,
        "timing": timing,
        "datasets": datasets,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
