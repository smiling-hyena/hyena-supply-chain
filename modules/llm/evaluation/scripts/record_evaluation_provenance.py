#!/usr/bin/env python3
"""Record immutable inputs and runtime provenance for a local LLM evaluation."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prepare_full_evaluation import nested_forbidden_keys, visible_record


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def describe(path: Path) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    return {
        "path": str(resolved),
        "size_bytes": resolved.stat().st_size,
        "sha256": sha256_file(resolved),
    }


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--input-variant", default="semantic-candidates")
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--model-config", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--prompt", type=Path, required=True)
    parser.add_argument("--policy", type=Path, action="append", required=True)
    parser.add_argument("--rule", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--source-input", type=Path, action="append", required=True)
    parser.add_argument("--tool", type=Path, action="append", required=True)
    parser.add_argument("--result", type=Path, action="append")
    parser.add_argument("--expected-count", type=int, default=80)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output}")

    records = read_jsonl(args.input)
    leaks: dict[str, list[str]] = {}
    for record in records:
        locations = nested_forbidden_keys(visible_record(record))
        if locations:
            leaks[str(record.get("sample_id"))] = locations
    if leaks:
        raise ValueError(f"forbidden model-visible fields in final input: {leaks}")
    unique_ids = {row.get("sample_id") for row in records}
    if len(records) != args.expected_count or len(unique_ids) != args.expected_count:
        raise ValueError(f"final input must contain {args.expected_count} unique records")

    model_config = json.loads(args.model_config.read_text(encoding="utf-8-sig"))
    model_entry = next(
        item for item in model_config["models"] if item.get("filename") == args.model.name
    )
    version = subprocess.run(
        [str(args.server.resolve(strict=True)), "--version"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    version_text = "\n".join(
        part.strip() for part in (version.stdout, version.stderr) if part.strip()
    )
    report = {
        "schema_version": "1.0",
        "candidate": args.candidate,
        "recorded_at_utc": datetime.now(UTC).isoformat(),
        "frozen_configuration": {
            "schema_mode": "v3-evidence-id",
            "input_variant": args.input_variant,
            "temperature": 0.0,
            "seed": 42,
            "max_output_tokens": 1600,
            "timeout_seconds": 180,
            "parallel_requests": 1,
            "semantic_rules_applied_after_raw_results": True,
        },
        "safety": {
            "static_only": True,
            "package_code_executed": False,
            "model_server_bind": "127.0.0.1",
            "forbidden_model_visible_fields": [],
            "sample_id_removed_by_runner": True,
        },
        "model": {
            "id": model_entry["id"],
            "revision": model_entry["revision"],
            "artifact": describe(args.model),
        },
        "runtime": {
            "version": version_text,
            "artifact": describe(args.server),
        },
        "prompt": {"version": args.prompt.stem, **describe(args.prompt)},
        "policies": [{"version": path.stem, **describe(path)} for path in args.policy],
        "semantic_rule": {"version": args.rule.stem, **describe(args.rule)},
        "configuration": describe(args.config),
        "final_model_input": {"records": len(records), **describe(args.input)},
        "ground_truth": describe(args.truth),
        "source_inputs": [describe(path) for path in args.source_input],
        "trusted_tools": [describe(path) for path in args.tool],
        "results": [describe(path) for path in (args.result or [])],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
