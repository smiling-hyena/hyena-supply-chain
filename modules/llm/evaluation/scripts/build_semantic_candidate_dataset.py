#!/usr/bin/env python3
"""Keep tagged static evidence, local context, and small manifest context only."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

MANIFEST_NAMES = {"package.json", "setup.py", "setup.cfg", "pyproject.toml", "pkg-info", "metadata"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--neighbor-lines", type=int, default=2)
    parser.add_argument("--manifest-prefix", type=int, default=12)
    parser.add_argument("--max-segments", type=int, default=160)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output}")
    rows = [
        json.loads(line)
        for line in args.input.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    selected_total = 0
    for row in rows:
        output_files = []
        remaining = args.max_segments
        for file_item in row.get("files", []):
            if remaining <= 0:
                break
            segments = file_item.get("evidence_segments", [])
            tagged_lines = {
                segment.get("line")
                for segment in segments
                if segment.get("tags") and isinstance(segment.get("line"), int)
            }
            name = Path(file_item["path"]).name.lower()
            selected = []
            for index, segment in enumerate(segments):
                line = segment.get("line")
                near_tag = isinstance(line, int) and any(
                    abs(line - tagged) <= args.neighbor_lines for tagged in tagged_lines
                )
                manifest_context = name in MANIFEST_NAMES and index < args.manifest_prefix
                if segment.get("tags") or near_tag or manifest_context:
                    selected.append(segment)
                if len(selected) >= remaining:
                    break
            if selected:
                output_files.append(
                    {
                        "path": file_item["path"],
                        "size_bytes": file_item.get("size_bytes"),
                        "sha256": file_item.get("sha256"),
                        "evidence_segments": selected,
                    }
                )
                remaining -= len(selected)
                selected_total += len(selected)
        row["files"] = output_files
        row["semantic_candidate_mode"] = "TAGGED_AND_LOCAL_CONTEXT"
        row["limitations"] = [
            *row.get("limitations", []),
            f"semantic candidate view limited to {args.max_segments} tagged/context segments",
        ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(
        json.dumps(
            {
                "records": len(rows),
                "selected_segments": selected_total,
                "ground_truth_added": False,
                "output": str(args.output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
