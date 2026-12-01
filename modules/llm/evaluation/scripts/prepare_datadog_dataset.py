#!/usr/bin/env python3
"""Prepare DataDog package samples as static-only model evidence.

The script reads files as bytes and decodes likely text. It never imports,
installs, compiles, or executes package content. Ground truth and provenance
are written only to the separate metadata output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

TEXT_EXTENSIONS = {
    ".bat",
    ".c",
    ".cfg",
    ".cjs",
    ".cmd",
    ".conf",
    ".cpp",
    ".css",
    ".env",
    ".h",
    ".hpp",
    ".htm",
    ".html",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".jsx",
    ".md",
    ".mjs",
    ".php",
    ".ps1",
    ".py",
    ".rb",
    ".rst",
    ".sh",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}
MANIFEST_NAMES = {
    "package.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "pipfile",
    "metadata",
    "pkg-info",
}
LIFECYCLE_NAMES = {
    "install.js",
    "preinstall.js",
    "postinstall.js",
    "prepare.js",
    "install.sh",
    "preinstall.sh",
    "postinstall.sh",
    "__init__.py",
}


def is_linklike(path: Path) -> bool:
    junction_check = getattr(path, "is_junction", None)
    if path.is_symlink() or bool(junction_check and junction_check()):
        return True
    try:
        stat_result = path.stat(follow_symlinks=False)
    except (FileNotFoundError, OSError):
        return False
    attributes = getattr(stat_result, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def safe_files(root: Path):
    resolved_root = root.resolve(strict=True)
    for current, directory_names, file_names in os.walk(
        resolved_root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        directory_names[:] = [
            name for name in directory_names if not is_linklike(current_path / name)
        ]
        for name in file_names:
            path = current_path / name
            if is_linklike(path):
                continue
            resolved = path.resolve(strict=True)
            if os.path.commonpath((str(resolved_root), str(resolved))) != str(resolved_root):
                continue
            yield path


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_file_bytes(path: Path) -> bytes:
    # pathlib.Path.read_bytes() uses unbuffered I/O on Python 3.14. Some
    # Windows filesystems reject that mode for otherwise ordinary files.
    with path.open("rb") as stream:
        return stream.read()


def decode_text(raw: bytes) -> tuple[str, str]:
    if b"\x00" in raw[:4096]:
        return "", "binary_or_nul"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace"), "utf-8-replaced"


def priority(path: Path, root: Path) -> tuple[int, str]:
    name = path.name.lower()
    relative = path.relative_to(root).as_posix().lower()
    if name in MANIFEST_NAMES:
        rank = 0
    elif name in LIFECYCLE_NAMES or any(
        token in name for token in ("install", "payload", "loader")
    ):
        rank = 1
    elif path.suffix.lower() in {
        ".js",
        ".cjs",
        ".mjs",
        ".ts",
        ".py",
        ".sh",
        ".ps1",
        ".bat",
        ".cmd",
    }:
        rank = 2
    else:
        rank = 3
    return rank, relative


def tree_digest(root: Path, files: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(files, key=lambda item: item.relative_to(root).as_posix().lower()):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(relative)
        digest.update(b"\x00")
        try:
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            # Preserve a deterministic indication that the file existed but
            # the operating system denied this process access to its bytes.
            digest.update(b"UNREADABLE")
            digest.update(str(path.stat().st_size).encode("ascii"))
        digest.update(b"\x00")
    return digest.hexdigest()


def prepare_record(
    candidate: dict,
    root: Path,
    max_file_bytes: int,
    max_files: int,
    max_characters: int,
    max_characters_per_file: int,
) -> tuple[dict, dict]:
    all_files = list(safe_files(root))
    candidates = [
        path
        for path in all_files
        if path.name.lower() in MANIFEST_NAMES
        or path.name.lower() in LIFECYCLE_NAMES
        or path.suffix.lower() in TEXT_EXTENSIONS
    ]
    candidates.sort(key=lambda path: priority(path, root))
    evidence_files = []
    limitations = []
    used_characters = 0
    considered = 0
    skipped_binary = 0
    skipped_oversized = 0
    read_errors = 0

    for path in candidates:
        if considered >= max_files:
            limitations.append(f"text candidate list limited to {max_files} files")
            break
        considered += 1
        relative = path.relative_to(root).as_posix()
        size = path.stat().st_size
        if size > max_file_bytes:
            skipped_oversized += 1
            limitations.append(f"skipped oversized file: {relative} ({size} bytes)")
            continue
        try:
            raw = read_file_bytes(path)
        except OSError:
            read_errors += 1
            limitations.append(f"operating system denied static read: {relative}")
            continue
        content, encoding = decode_text(raw)
        if encoding == "binary_or_nul":
            skipped_binary += 1
            continue
        remaining = max_characters - used_characters
        if remaining <= 0:
            limitations.append("package text truncated at total character budget")
            break
        allowance = min(remaining, max_characters_per_file)
        included = content[:allowance]
        if len(included) < len(content):
            limitations.append(f"truncated file: {relative}")
        evidence_files.append(
            {
                "path": relative,
                "size_bytes": size,
                "sha256": sha256_bytes(raw),
                "encoding": encoding,
                "content": included,
            }
        )
        used_characters += len(included)

    record = {
        "schema_version": "1.1",
        "sample_id": candidate["sample_id"],
        "ecosystem": candidate["ecosystem"],
        "package_name": candidate["package_name"],
        "version": candidate.get("version"),
        "analysis_mode": "STATIC_ONLY",
        "files": evidence_files,
        "limitations": limitations,
    }
    metadata = {
        "sample_id": candidate["sample_id"],
        "source_path": str(root),
        "source_tree_sha256": tree_digest(root, all_files),
        "source_file_count": len(all_files),
        "text_candidates": len(candidates),
        "evidence_files": len(evidence_files),
        "evidence_characters": used_characters,
        "skipped_binary": skipped_binary,
        "skipped_oversized": skipped_oversized,
        "read_errors": read_errors,
        "ground_truth": candidate["ground_truth"],
        "malware_type": candidate["malware_type"],
        "dataset_category": candidate["dataset_category"],
        "repository_path": candidate["repository_path"],
    }
    return record, metadata


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Prepare static-only DataDog package evidence as JSONL."
    )
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--extraction-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--metadata-output", type=Path, required=True)
    parser.add_argument("--run-manifest", type=Path, required=True)
    parser.add_argument("--max-file-bytes", type=int, default=262144)
    parser.add_argument("--max-files", type=int, default=200)
    parser.add_argument("--max-characters", type=int, default=24000)
    parser.add_argument("--max-characters-per-file", type=int, default=6000)
    args = parser.parse_args()

    for path in (args.output, args.metadata_output, args.run_manifest):
        if path.exists():
            raise FileExistsError(f"refusing to overwrite output: {path}")

    candidate_document = json.loads(args.candidates.read_text(encoding="utf-8-sig"))
    extraction_document = json.loads(args.extraction_manifest.read_text(encoding="utf-8-sig"))
    candidates = candidate_document["candidates"]
    extractions = {item["sample_id"]: item for item in extraction_document["samples"]}
    if len(candidates) != 40 or len(extractions) != 40:
        raise ValueError("expected exactly 40 approved candidates and extractions")
    if len({item["sample_id"] for item in candidates}) != 40:
        raise ValueError("candidate sample IDs are not unique")

    extraction_root = Path(extraction_document["extraction_root"]).resolve(strict=True)
    prepared_records = []
    metadata_records = []
    for candidate in candidates:
        sample_id = candidate["sample_id"]
        extraction = extractions.get(sample_id)
        if not extraction or not extraction.get("extracted"):
            raise ValueError(f"missing successful extraction: {sample_id}")
        sample_root = Path(extraction["destination"]).resolve(strict=True)
        if os.path.commonpath((str(extraction_root), str(sample_root))) != str(extraction_root):
            raise ValueError(f"sample destination escaped extraction root: {sample_id}")
        record, metadata = prepare_record(
            candidate,
            sample_root,
            args.max_file_bytes,
            args.max_files,
            args.max_characters,
            args.max_characters_per_file,
        )
        if not record["files"]:
            raise ValueError(f"no static text evidence found: {sample_id}")
        prepared_records.append(record)
        metadata_records.append(metadata)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.metadata_output.parent.mkdir(parents=True, exist_ok=True)
    args.run_manifest.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        for record in prepared_records:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    with args.metadata_output.open("x", encoding="utf-8", newline="\n") as stream:
        for record in metadata_records:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")

    run_manifest = {
        "schema_version": "1.0",
        "mode": "STATIC_ONLY",
        "sample_count": len(prepared_records),
        "model_input": str(args.output.resolve()),
        "separate_ground_truth": str(args.metadata_output.resolve()),
        "model_visible_fields": [
            "schema_version",
            "sample_id",
            "ecosystem",
            "package_name",
            "version",
            "analysis_mode",
            "files",
            "limitations",
        ],
        "ground_truth_model_visible": False,
        "limits": {
            "max_file_bytes": args.max_file_bytes,
            "max_files": args.max_files,
            "max_characters": args.max_characters,
            "max_characters_per_file": args.max_characters_per_file,
        },
        "input_sha256": hashlib.sha256(read_file_bytes(args.output)).hexdigest(),
        "metadata_sha256": hashlib.sha256(read_file_bytes(args.metadata_output)).hexdigest(),
    }
    args.run_manifest.write_text(
        json.dumps(run_manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "samples_prepared": len(prepared_records),
                "evidence_files": sum(len(item["files"]) for item in prepared_records),
                "evidence_characters": sum(
                    item["evidence_characters"] for item in metadata_records
                ),
                "output": str(args.output),
                "metadata": str(args.metadata_output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
