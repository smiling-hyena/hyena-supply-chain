#!/usr/bin/env python3
"""Replace free-form source contents with deterministic static evidence IDs.

The script only transforms already-prepared text. It never imports, installs,
executes, builds, or contacts anything referenced by package content.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def split_exact_fragments(line: str, maximum: int) -> list[str]:
    stripped = line.strip()
    if not stripped:
        return []
    return [stripped[start : start + maximum] for start in range(0, len(stripped), maximum)]


def transform(record: dict, max_segments: int, max_per_file: int, max_fragment_chars: int) -> dict:
    transformed_files = []
    next_id = 1
    total_segments = 0
    catalog_limited = False
    for file_item in record.get("files", []):
        if total_segments >= max_segments:
            catalog_limited = True
            break
        segments = []
        content = file_item.get("content", "")
        for line_number, line in enumerate(content.splitlines(), 1):
            for segment_number, text in enumerate(
                split_exact_fragments(line, max_fragment_chars), 1
            ):
                if len(segments) >= max_per_file or total_segments >= max_segments:
                    catalog_limited = True
                    break
                evidence_id = f"E{next_id:04d}"
                segments.append(
                    {
                        "id": evidence_id,
                        "line": line_number,
                        "segment": segment_number,
                        "text": text,
                    }
                )
                next_id += 1
                total_segments += 1
            if len(segments) >= max_per_file or total_segments >= max_segments:
                break
        if segments:
            transformed_files.append(
                {
                    "path": file_item["path"],
                    "size_bytes": file_item.get("size_bytes"),
                    "sha256": file_item.get("sha256"),
                    "evidence_segments": segments,
                }
            )
    limitations = list(record.get("limitations", []))
    if catalog_limited:
        limitations.append(
            f"evidence catalog limited to {max_segments} total and {max_per_file} per file"
        )
    return {
        "schema_version": "3.0",
        "sample_id": record["sample_id"],
        "ecosystem": record["ecosystem"],
        "package_name": record["package_name"],
        "version": record.get("version"),
        "analysis_mode": "STATIC_ONLY",
        "evidence_mode": "ID_ONLY",
        "files": transformed_files,
        "limitations": limitations,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-segments", type=int, default=500)
    parser.add_argument("--max-segments-per-file", type=int, default=120)
    parser.add_argument("--max-fragment-characters", type=int, default=240)
    parser.add_argument("--expected-count", type=int, default=8)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output}")
    source_rows = [
        json.loads(line)
        for line in args.input.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    transformed = [
        transform(row, args.max_segments, args.max_segments_per_file, args.max_fragment_characters)
        for row in source_rows
    ]
    if (
        len(transformed) != args.expected_count
        or len({row["sample_id"] for row in transformed}) != args.expected_count
    ):
        raise ValueError(f"expected {args.expected_count} unique records")
    if any("content" in file_item for row in transformed for file_item in row["files"]):
        raise ValueError("free-form content leaked into ID-only input")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        for row in transformed:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(
        json.dumps(
            {
                "records": len(transformed),
                "segments": sum(
                    len(file_item["evidence_segments"])
                    for row in transformed
                    for file_item in row["files"]
                ),
                "free_form_content_fields": 0,
                "output": str(args.output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
