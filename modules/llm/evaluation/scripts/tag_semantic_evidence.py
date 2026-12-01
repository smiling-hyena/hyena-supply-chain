#!/usr/bin/env python3
"""Add deterministic lexical tags to static evidence segments.

Tags are retrieval hints, not verdicts. This reads prepared JSON only and
never imports or executes package content.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

RULES = (
    (
        "LIFECYCLE_TRIGGER",
        re.compile(r'["\'](?:preinstall|postinstall|install|prepare)["\']\s*:', re.I),
    ),
    (
        "PYPI_INSTALL_HOOK",
        re.compile(
            r'setuptools\.command\.install|class\s+\w+\s*\(install\)|cmdclass|["\']install["\']\s*:',
            re.I,
        ),
    ),
    ("ENTRYPOINT_CALL", re.compile(r"from\s+\w+\s+import\s+main|\bmain\s*\(\s*\)", re.I)),
    (
        "PROCESS_EXECUTION",
        re.compile(
            r"child_process|execSync|\bspawn\s*\(|subprocess\.|os\.system|\bPopen\s*\(|\bexec\s*\(|\beval\s*\(",
            re.I,
        ),
    ),
    (
        "SENSITIVE_SOURCE",
        re.compile(
            r"process\.env|os\.environ|platform\.node\s*\(|getpass\.getuser\s*\(|os\.getcwd\s*\(|os\.(?:userInfo|hostname|platform|arch|cpus)\s*\(|TOKEN|PASSWORD|SECRET|wallet|credential",
            re.I,
        ),
    ),
    (
        "NETWORK_SINK",
        re.compile(
            r"http\.request|https\.request|urlopen\s*\(|requests\.(?:get|post|request)\s*\(|fetch\s*\(|socket\.|\.end\s*\(|\.send\s*\(",
            re.I,
        ),
    ),
    ("URL_LITERAL", re.compile(r"https?://", re.I)),
    (
        "ENCODING_OR_OBFUSCATION",
        re.compile(r"base64|b64decode|fromCharCode|atob\s*\(|Buffer\.from|decode\s*\(", re.I),
    ),
    (
        "FILE_COLLECTION",
        re.compile(
            r"readFile|read_text|read_bytes|glob\s*\(|walk\s*\(|homedir|\.ssh|\.npmrc", re.I
        ),
    ),
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output}")
    rows = [
        json.loads(line)
        for line in args.input.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    tag_counts: dict[str, int] = {}
    tagged_segments = 0
    for row in rows:
        row["semantic_tags"] = "LEXICAL_HINTS_ONLY_NOT_GROUND_TRUTH"
        for file_item in row.get("files", []):
            for segment in file_item.get("evidence_segments", []):
                tags = [name for name, pattern in RULES if pattern.search(segment.get("text", ""))]
                if tags:
                    segment["tags"] = tags
                    tagged_segments += 1
                    for tag in tags:
                        tag_counts[tag] = tag_counts.get(tag, 0) + 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(
        json.dumps(
            {
                "records": len(rows),
                "tagged_segments": tagged_segments,
                "tag_counts": tag_counts,
                "ground_truth_added": False,
                "output": str(args.output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
