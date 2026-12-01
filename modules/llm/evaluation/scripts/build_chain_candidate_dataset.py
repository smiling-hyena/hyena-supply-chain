#!/usr/bin/env python3
"""Build evidence-ID candidate views with conservative static chain links.

The input is already-prepared tagged JSON text. Package content is never
imported, installed, executed, compiled, or used as a command.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
from pathlib import Path
from typing import Any

MANIFEST_NAMES = {
    "package.json",
    "setup.py",
    "setup.cfg",
    "pyproject.toml",
    "pkg-info",
    "metadata",
}
TRIGGER_TAGS = {"LIFECYCLE_TRIGGER", "PYPI_INSTALL_HOOK"}
SOURCE_TAGS = {"SENSITIVE_SOURCE", "FILE_COLLECTION"}
ACTION_TAGS = {"PROCESS_EXECUTION", "ENCODING_OR_OBFUSCATION", "FILE_COLLECTION"}
SINK_TAGS = {"NETWORK_SINK"}
SCRIPT_REFERENCE = re.compile(
    r"(?<![\w.-])([@\w./\\-]+\.(?:c?m?js|tsx?|py|sh|ps1))(?![\w.-])", re.I
)
PYTHON_FROM_IMPORT = re.compile(
    r"\bfrom\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s+import\s+([A-Za-z_]\w*)"
)
PYTHON_IMPORT = re.compile(r"\bimport\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)")


def normalize_path(value: str) -> str:
    return value.replace("\\", "/").lower().lstrip("./")


def segments(record: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {"path": file_item["path"], **segment}
        for file_item in record.get("files", [])
        for segment in file_item.get("evidence_segments", [])
        if isinstance(segment, dict)
    ]


def tagged(items: list[dict[str, Any]], names: set[str]) -> list[dict[str, Any]]:
    return [item for item in items if names.intersection(item.get("tags", []))]


def ids_with_tags(items: list[dict[str, Any]], names: set[str]) -> list[str]:
    return [item["id"] for item in tagged(items, names)]


def complete_chain(
    source_ids: list[str],
    action_ids: list[str],
    sink_ids: list[str],
    url_ids: list[str],
) -> bool:
    sensitive_network = bool(source_ids and sink_ids)
    download_execution = bool(url_ids and action_ids)
    return sensitive_network or download_execution


def chain(
    chain_id: str,
    trigger_ids: list[str],
    target_path: str,
    target_items: list[dict[str, Any]],
    link_method: str,
) -> dict[str, Any]:
    source_ids = ids_with_tags(target_items, SOURCE_TAGS)
    action_ids = ids_with_tags(target_items, ACTION_TAGS)
    sink_ids = ids_with_tags(target_items, SINK_TAGS)
    url_ids = ids_with_tags(target_items, {"URL_LITERAL"})
    support_ids = list(dict.fromkeys([*source_ids, *action_ids, *sink_ids, *url_ids]))
    return {
        "chain_id": chain_id,
        "trigger_evidence_ids": trigger_ids,
        "target_path": target_path,
        "source_evidence_ids": source_ids,
        "action_evidence_ids": action_ids,
        "sink_evidence_ids": sink_ids,
        "url_evidence_ids": url_ids,
        "supporting_evidence_ids": support_ids,
        "link_method": link_method,
        "complete": complete_chain(source_ids, action_ids, sink_ids, url_ids),
    }


def npm_chains(record: dict[str, Any]) -> list[dict[str, Any]]:
    all_items = segments(record)
    lifecycle = [
        item
        for item in tagged(all_items, {"LIFECYCLE_TRIGGER"})
        if Path(normalize_path(item["path"])).name == "package.json"
    ]
    paths = [file_item["path"] for file_item in record.get("files", [])]
    output: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for trigger in lifecycle:
        references = [normalize_path(value) for value in SCRIPT_REFERENCE.findall(trigger["text"])]
        for reference in references:
            matching_paths = [
                path
                for path in paths
                if normalize_path(path).endswith(reference)
                or Path(normalize_path(path)).name == Path(reference).name
            ]
            for path in matching_paths:
                key = (trigger["id"], path)
                if key in seen:
                    continue
                seen.add(key)
                target_items = [item for item in all_items if item["path"] == path]
                output.append(
                    chain(
                        f"C{len(output) + 1:03d}",
                        [trigger["id"]],
                        path,
                        target_items,
                        "NPM_LIFECYCLE_LITERAL_TARGET",
                    )
                )
    return output


def python_modules(items: list[dict[str, Any]]) -> set[str]:
    modules: set[str] = set()
    for item in items:
        text = item.get("text", "")
        modules.update(match.group(1) for match in PYTHON_FROM_IMPORT.finditer(text))
        modules.update(match.group(1) for match in PYTHON_IMPORT.finditer(text))
    return modules


def module_matches_path(module: str, path: str) -> bool:
    normalized = normalize_path(path)
    module_path = module.lower().replace(".", "/")
    module_file = f"{module_path}.py"
    package_file = f"{module_path}/__init__.py"
    return (
        normalized in (module_file, package_file)
        or normalized.endswith(f"/{module_file}")
        or normalized.endswith(f"/{package_file}")
    )


def pypi_chains(record: dict[str, Any]) -> list[dict[str, Any]]:
    all_items = segments(record)
    hooks = tagged(all_items, {"PYPI_INSTALL_HOOK"})
    output: list[dict[str, Any]] = []
    seen: set[tuple[tuple[str, ...], str]] = set()
    hook_paths = sorted({item["path"] for item in hooks})
    for hook_path in hook_paths:
        hook_items = [item for item in hooks if item["path"] == hook_path]
        manifest_items = [item for item in all_items if item["path"] == hook_path]
        entry_items = tagged(manifest_items, {"ENTRYPOINT_CALL"})
        if not entry_items:
            continue
        modules = python_modules(manifest_items)
        matching_paths = sorted(
            {
                file_item["path"]
                for file_item in record.get("files", [])
                for module in modules
                if module_matches_path(module, file_item["path"])
            }
        )
        trigger_ids = list(
            dict.fromkeys(
                [item["id"] for item in hook_items] + [item["id"] for item in entry_items]
            )
        )
        for path in matching_paths:
            key = (tuple(trigger_ids), path)
            if key in seen:
                continue
            seen.add(key)
            target_items = [item for item in all_items if item["path"] == path]
            output.append(
                chain(
                    f"C{len(output) + 1:03d}",
                    trigger_ids,
                    path,
                    target_items,
                    "PYPI_HOOK_STATIC_IMPORT_TARGET",
                )
            )
    return output


def candidate_chains(record: dict[str, Any]) -> list[dict[str, Any]]:
    if record.get("ecosystem") == "npm":
        return npm_chains(record)
    if record.get("ecosystem") == "pypi":
        return pypi_chains(record)
    return []


def chain_ids(chains: list[dict[str, Any]]) -> list[str]:
    fields = (
        "trigger_evidence_ids",
        "source_evidence_ids",
        "action_evidence_ids",
        "sink_evidence_ids",
        "url_evidence_ids",
    )
    return list(
        dict.fromkeys(
            evidence_id for item in chains for field in fields for evidence_id in item[field]
        )
    )


def transform(
    record: dict[str, Any],
    *,
    neighbor_lines: int,
    manifest_prefix: int,
    max_segments: int,
) -> dict[str, Any]:
    output = copy.deepcopy(record)
    chains = candidate_chains(record)
    mandatory_ids = chain_ids(chains)
    mandatory_id_set = set(mandatory_ids)
    if len(mandatory_ids) > max_segments:
        raise ValueError(
            f"{record.get('sample_id')}: {len(mandatory_ids)} linked segments exceed limit"
        )
    ranked_ids: list[str] = []

    def add(evidence_id: str) -> None:
        if evidence_id not in ranked_ids:
            ranked_ids.append(evidence_id)

    for evidence_id in mandatory_ids:
        add(evidence_id)
    for file_item in record.get("files", []):
        file_segments = file_item.get("evidence_segments", [])
        name = Path(file_item["path"]).name.lower()
        if name in MANIFEST_NAMES:
            for segment in file_segments[:manifest_prefix]:
                add(segment["id"])
        tagged_lines = {
            segment.get("line")
            for segment in file_segments
            if segment.get("tags") and isinstance(segment.get("line"), int)
        }
        for segment in file_segments:
            line = segment.get("line")
            near_tag = isinstance(line, int) and any(
                abs(line - tagged_line) <= neighbor_lines for tagged_line in tagged_lines
            )
            if segment.get("tags") or near_tag:
                add(segment["id"])
    selected_ids = set(ranked_ids[:max_segments])
    if not mandatory_id_set.issubset(selected_ids):
        raise ValueError(f"{record.get('sample_id')}: linked evidence was truncated")
    output_files = []
    for file_item in record.get("files", []):
        selected = [
            segment
            for segment in file_item.get("evidence_segments", [])
            if segment["id"] in selected_ids
        ]
        if selected:
            output_files.append({**file_item, "evidence_segments": selected})
    output["files"] = output_files
    output["candidate_chains"] = chains
    output["candidate_chain_semantics"] = "STATIC_LINKS_ONLY_NOT_GROUND_TRUTH"
    output["semantic_candidate_mode"] = "STATICALLY_LINKED_CHAIN_CONTEXT"
    output["limitations"] = [
        *record.get("limitations", []),
        f"chain candidate view limited to {max_segments} linked/tagged/context segments",
    ]
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--neighbor-lines", type=int, default=2)
    parser.add_argument("--manifest-prefix", type=int, default=12)
    parser.add_argument("--max-segments", type=int, default=160)
    parser.add_argument("--expected-count", type=int, default=80)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite: {args.output}")
    rows = [
        json.loads(line)
        for line in args.input.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if len(rows) != args.expected_count or len({row.get("sample_id") for row in rows}) != len(rows):
        raise ValueError(f"expected {args.expected_count} unique records")
    transformed = [
        transform(
            row,
            neighbor_lines=args.neighbor_lines,
            manifest_prefix=args.manifest_prefix,
            max_segments=args.max_segments,
        )
        for row in rows
    ]
    summary = {
        "records": len(transformed),
        "candidate_chains": sum(len(row["candidate_chains"]) for row in transformed),
        "complete_chains": sum(
            chain_item["complete"] for row in transformed for chain_item in row["candidate_chains"]
        ),
        "selected_segments": sum(
            len(file_item["evidence_segments"]) for row in transformed for file_item in row["files"]
        ),
        "ground_truth_used": False,
        "package_code_executed": False,
        "dry_run": args.dry_run,
        "output": str(args.output),
    }
    if not args.dry_run:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            for row in transformed:
                stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
