#!/usr/bin/env python3
"""Convert package directories into static-only JSONL records.

Files are read as bytes/text only. Package code is never imported or executed.
Ground-truth metadata is written separately and never copied into model inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

DEFAULT_EXTENSIONS = {
    ".json",
    ".js",
    ".cjs",
    ".mjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".py",
    ".toml",
    ".cfg",
    ".ini",
    ".txt",
    ".md",
}
PRIORITY_NAMES = {"package.json", "pyproject.toml", "setup.cfg", "setup.py", "requirements.txt"}


def is_linklike(path: Path) -> bool:
    junction_check = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(junction_check and junction_check())


def safe_files(root: Path):
    resolved_root = root.resolve()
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
            resolved = path.resolve()
            if os.path.commonpath((str(resolved_root), str(resolved))) != str(resolved_root):
                continue
            yield path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def decode_text(raw: bytes) -> tuple[str, str]:
    if b"\x00" in raw[:4096]:
        return "", "binary_or_nul"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace"), "utf-8-replaced"


def detect_ecosystem(package_dir: Path) -> str:
    if (package_dir / "package.json").is_file():
        return "npm"
    if any((package_dir / name).is_file() for name in ("pyproject.toml", "setup.py", "setup.cfg")):
        return "pypi"
    return "unknown"


def package_identity(package_dir: Path, ecosystem: str) -> tuple[str, str | None]:
    name = package_dir.name
    version = None
    manifest = package_dir / "package.json"
    if ecosystem == "npm" and manifest.is_file() and manifest.stat().st_size <= 262144:
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                name = str(data.get("name") or name)
                version = str(data["version"]) if data.get("version") is not None else None
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
    return name, version


def collect_package(package_dir: Path, max_file_bytes: int, max_files: int, max_chars: int) -> dict:
    ecosystem = detect_ecosystem(package_dir)
    name, version = package_identity(package_dir, ecosystem)
    candidates = [p for p in safe_files(package_dir) if p.is_file()]
    candidates = [
        p for p in candidates if p.name in PRIORITY_NAMES or p.suffix.lower() in DEFAULT_EXTENSIONS
    ]
    candidates.sort(
        key=lambda p: (p.name not in PRIORITY_NAMES, str(p.relative_to(package_dir)).lower())
    )
    files = []
    used_chars = 0
    limitations = []
    for path in candidates[:max_files]:
        relative = path.relative_to(package_dir).as_posix()
        size = path.stat().st_size
        if size > max_file_bytes:
            limitations.append(f"skipped oversized file: {relative} ({size} bytes)")
            continue
        raw = path.read_bytes()
        content, encoding = decode_text(raw)
        if not content and encoding == "binary_or_nul":
            limitations.append(f"skipped binary-like file: {relative}")
            continue
        remaining = max_chars - used_chars
        if remaining <= 0:
            limitations.append("package text truncated at character budget")
            break
        included = content[:remaining]
        if len(included) < len(content):
            limitations.append(f"truncated file at character budget: {relative}")
        files.append(
            {
                "path": relative,
                "size_bytes": size,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "encoding": encoding,
                "content": included,
            }
        )
        used_chars += len(included)
    if len(candidates) > max_files:
        limitations.append(f"file list limited to {max_files} entries")
    return {
        "schema_version": "1.0",
        "sample_id": hashlib.sha256(str(package_dir.resolve()).encode("utf-8")).hexdigest()[:16],
        "ecosystem": ecosystem,
        "package_name": name,
        "version": version,
        "analysis_mode": "STATIC_ONLY",
        "files": files,
        "limitations": limitations,
    }


def discover_packages(source: Path) -> list[Path]:
    direct_markers = ("package.json", "pyproject.toml", "setup.py", "setup.cfg")
    if any((source / marker).is_file() for marker in direct_markers):
        return [source]
    packages = []
    for child in sorted(source.iterdir()):
        if (
            child.is_dir()
            and not is_linklike(child)
            and any((child / marker).is_file() for marker in direct_markers)
        ):
            packages.append(child)
    return packages


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare static package evidence as JSONL.")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--metadata-output", type=Path, required=True)
    parser.add_argument("--max-file-bytes", type=int, default=262144)
    parser.add_argument("--max-files", type=int, default=200)
    parser.add_argument("--max-characters", type=int, default=12000)
    args = parser.parse_args()
    packages = discover_packages(args.source.resolve())
    if not packages:
        raise SystemExit("No package directories found. Nothing was executed.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.metadata_output.parent.mkdir(parents=True, exist_ok=True)
    with (
        args.output.open("x", encoding="utf-8", newline="\n") as output,
        args.metadata_output.open("x", encoding="utf-8", newline="\n") as metadata,
    ):
        for package in packages:
            record = collect_package(
                package, args.max_file_bytes, args.max_files, args.max_characters
            )
            output.write(json.dumps(record, ensure_ascii=False) + "\n")
            meta = {
                "sample_id": record["sample_id"],
                "source_path": str(package.resolve()),
                "source_tree_sha256": hashlib.sha256(
                    "".join(
                        sorted(sha256_file(p) for p in safe_files(package) if p.is_file())
                    ).encode("ascii")
                ).hexdigest(),
                "ground_truth": None,
            }
            metadata.write(json.dumps(meta, ensure_ascii=False) + "\n")
    print(
        json.dumps(
            {
                "packages_prepared": len(packages),
                "output": str(args.output),
                "metadata": str(args.metadata_output),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
