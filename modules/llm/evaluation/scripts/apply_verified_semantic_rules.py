#!/usr/bin/env python3
"""Apply conservative evidence-backed verdict consistency rules.

The rules use only static evidence tags/text and never read ground truth. The
original model verdict and raw response are retained for audit.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
from pathlib import Path


def read_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def first(entries: list[dict]) -> dict | None:
    return entries[0] if entries else None


def adjudicate(record: dict) -> dict:
    catalog = []
    for file_item in record.get("files", []):
        for segment in file_item.get("evidence_segments", []):
            catalog.append({"path": file_item["path"], **segment})

    def tagged(tag: str, *, path: str | None = None) -> list[dict]:
        return [
            item
            for item in catalog
            if tag in item.get("tags", []) and (path is None or item["path"] == path)
        ]

    ecosystem = record.get("ecosystem")
    lifecycle = [
        item for item in tagged("LIFECYCLE_TRIGGER") if basename(item["path"]) == "package.json"
    ]
    pypi_hooks = [
        item
        for item in tagged("PYPI_INSTALL_HOOK")
        if basename(item["path"]) in {"setup.py", "setup.cfg", "pyproject.toml"}
    ]
    decision = {
        "model_verdict": None,
        "final_verdict": None,
        "override_applied": False,
        "rule": "NO_VERIFIED_OVERRIDE",
        "reason": "No conservative verified semantic rule matched.",
        "evidence_ids": [],
    }

    if ecosystem == "npm":
        for trigger in lifecycle:
            target_files = [
                file_item["path"]
                for file_item in record.get("files", [])
                if basename(file_item["path"]) != "package.json"
                and basename(file_item["path"]) in trigger.get("text", "").lower()
            ]
            for target in target_files:
                source = first(tagged("SENSITIVE_SOURCE", path=target))
                sink = first(tagged("NETWORK_SINK", path=target))
                if source and sink:
                    decision.update(
                        {
                            "override_applied": True,
                            "rule": "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK",
                            "reason": (
                                "Lifecycle target statically contains a sensitive source "
                                "and network sink."
                            ),
                            "evidence_ids": [trigger["id"], source["id"], sink["id"]],
                        }
                    )
                    return decision
                process = first(tagged("PROCESS_EXECUTION", path=target))
                downloader = first(
                    [
                        item
                        for item in catalog
                        if item["path"] == target
                        and re.search(
                            r'curl|wget|download|https?://[^\s"\']+(?:install|payload)',
                            item.get("text", ""),
                            re.I,
                        )
                    ]
                )
                if process and downloader:
                    decision.update(
                        {
                            "override_applied": True,
                            "rule": "NPM_INSTALL_TO_DOWNLOAD_AND_PROCESS_EXECUTION",
                            "reason": (
                                "Lifecycle target statically contains a download command "
                                "and process execution."
                            ),
                            "evidence_ids": [trigger["id"], downloader["id"], process["id"]],
                        }
                    )
                    return decision

    if ecosystem == "pypi" and pypi_hooks:
        for hook in pypi_hooks:
            hook_path = hook["path"]
            entry = first(tagged("ENTRYPOINT_CALL", path=hook_path))
            if not entry:
                continue
            for file_item in record.get("files", []):
                path = file_item["path"]
                source = first(tagged("SENSITIVE_SOURCE", path=path))
                sink = first(tagged("NETWORK_SINK", path=path))
                url = first(tagged("URL_LITERAL", path=path))
                if source and sink and url:
                    decision.update(
                        {
                            "override_applied": True,
                            "rule": "PYPI_INSTALL_HOOK_TO_SENSITIVE_NETWORK_SINK",
                            "reason": (
                                "Custom install hook invokes code that collects sensitive "
                                "context and sends it to a URL."
                            ),
                            "evidence_ids": [
                                hook["id"],
                                entry["id"],
                                source["id"],
                                url["id"],
                                sink["id"],
                            ],
                        }
                    )
                    return decision
    return decision


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output}")
    inputs = {row["sample_id"]: row for row in read_jsonl(args.inputs)}
    results = read_jsonl(args.results)
    output_rows = []
    overrides = 0
    for result in results:
        sample_id = result["sample_id"]
        parsed = result.get("parsed_response")
        if sample_id not in inputs or not isinstance(parsed, dict):
            output_rows.append(result)
            continue
        updated = copy.deepcopy(result)
        decision = adjudicate(inputs[sample_id])
        model_verdict = parsed.get("verdict")
        decision["model_verdict"] = model_verdict
        decision["final_verdict"] = "MALICIOUS" if decision["override_applied"] else model_verdict
        if decision["override_applied"]:
            updated["parsed_response"]["verdict"] = "MALICIOUS"
            updated["parsed_response"]["confidence"] = max(
                int(updated["parsed_response"].get("confidence", 0)), 85
            )
            overrides += 1
        updated["semantic_adjudication"] = decision
        output_rows.append(updated)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        for row in output_rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(
        json.dumps(
            {
                "records": len(output_rows),
                "overrides": overrides,
                "ground_truth_used": False,
                "output": str(args.output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
