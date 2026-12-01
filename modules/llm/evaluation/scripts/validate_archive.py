#!/usr/bin/env python3
"""Validate ZIP archives without executing their contents.

Dry-run validation is the default. Extraction requires both --extract and the
explicit acknowledgement flag. This module imports no package content.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import sys
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

WINDOWS_DEVICE_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


@dataclass
class Limits:
    max_entries: int = 2000
    max_uncompressed_bytes: int = 200 * 1024 * 1024
    max_ratio: float = 100.0
    max_path_characters: int = 240


class UnsafeArchive(ValueError):
    pass


def _is_device_component(component: str) -> bool:
    base = component.rstrip(" .").split(".", 1)[0].upper()
    return base in WINDOWS_DEVICE_NAMES


def _safe_parts(name: str, limits: Limits) -> tuple[str, ...]:
    normalized = name.replace("\\", "/")
    if not normalized or normalized.startswith("/"):
        raise UnsafeArchive("empty or absolute path")
    if len(normalized) > limits.max_path_characters:
        raise UnsafeArchive("archive path is too long")
    if re.match(r"^[A-Za-z]:", normalized) or normalized.startswith("//"):
        raise UnsafeArchive("drive, UNC, or device path")
    path = PurePosixPath(normalized)
    parts = tuple(part for part in path.parts if part not in ("", "."))
    if not parts or ".." in parts:
        raise UnsafeArchive("path traversal")
    if any(":" in part or _is_device_component(part) for part in parts):
        raise UnsafeArchive("Windows device name or alternate data stream")
    return parts


def _is_link(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    windows_reparse_attribute = bool(info.external_attr & 0x0400)
    return stat.S_ISLNK(unix_mode) or windows_reparse_attribute


def _is_linklike_path(path: Path) -> bool:
    junction_check = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(junction_check and junction_check())


def inspect_zip(path: Path, limits: Limits) -> dict:
    findings: list[dict] = []
    total_uncompressed = 0
    total_compressed = 0
    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        if len(infos) > limits.max_entries:
            raise UnsafeArchive(f"entry count {len(infos)} exceeds {limits.max_entries}")
        seen: set[tuple[str, ...]] = set()
        for info in infos:
            try:
                parts = _safe_parts(info.filename, limits)
                if parts in seen:
                    raise UnsafeArchive("duplicate output path")
                seen.add(parts)
                if _is_link(info):
                    raise UnsafeArchive("symbolic link entry")
                total_uncompressed += info.file_size
                total_compressed += info.compress_size
                if total_uncompressed > limits.max_uncompressed_bytes:
                    raise UnsafeArchive("total uncompressed size limit exceeded")
                ratio = info.file_size / max(info.compress_size, 1)
                if ratio > limits.max_ratio and info.file_size > 1024 * 1024:
                    raise UnsafeArchive(f"suspicious compression ratio {ratio:.1f}")
                findings.append(
                    {
                        "name": "/".join(parts),
                        "uncompressed_bytes": info.file_size,
                        "compressed_bytes": info.compress_size,
                        "encrypted": bool(info.flag_bits & 0x1),
                        "directory": info.is_dir(),
                        "status": "accepted",
                    }
                )
            except UnsafeArchive as exc:
                findings.append({"name": info.filename, "status": "rejected", "reason": str(exc)})
                raise UnsafeArchive(f"{info.filename!r}: {exc}") from exc
    overall_ratio = total_uncompressed / max(total_compressed, 1)
    if overall_ratio > limits.max_ratio and total_uncompressed > 1024 * 1024:
        raise UnsafeArchive(f"overall compression ratio {overall_ratio:.1f} is suspicious")
    return {
        "archive": str(path.resolve()),
        "safe": True,
        "entry_count": len(findings),
        "total_uncompressed_bytes": total_uncompressed,
        "total_compressed_bytes": total_compressed,
        "entries": findings,
        "limits": asdict(limits),
    }


def _assert_no_reparse_points(path: Path, root: Path) -> None:
    current = root
    for part in path.relative_to(root).parts[:-1]:
        current = current / part
        if current.exists() and _is_linklike_path(current):
            raise UnsafeArchive(f"link or reparse-like parent detected: {current}")


def extract_zip(path: Path, destination: Path, password: bytes | None, limits: Limits) -> dict:
    report = inspect_zip(path, limits)
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    if _is_linklike_path(destination):
        raise UnsafeArchive("destination must not be a link")
    with zipfile.ZipFile(path, "r") as archive:
        for info in archive.infolist():
            parts = _safe_parts(info.filename, limits)
            target = destination.joinpath(*parts)
            resolved_parent = target.parent.resolve()
            if os.path.commonpath((str(destination), str(resolved_parent))) != str(destination):
                raise UnsafeArchive("resolved extraction path escapes destination")
            _assert_no_reparse_points(target, destination)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                raise UnsafeArchive(f"refusing to overwrite existing file: {target}")
            with archive.open(info, "r", pwd=password) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
    report["extracted_to"] = str(destination)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely inspect a ZIP archive; dry-run is the default."
    )
    parser.add_argument("archive", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--extract", action="store_true")
    parser.add_argument("--destination", type=Path)
    parser.add_argument(
        "--password-file", type=Path, help="Read ZIP password from a local text file."
    )
    parser.add_argument("--i-understand-risk", action="store_true")
    parser.add_argument("--max-entries", type=int, default=2000)
    parser.add_argument("--max-uncompressed-bytes", type=int, default=200 * 1024 * 1024)
    parser.add_argument("--max-ratio", type=float, default=100.0)
    args = parser.parse_args()
    limits = Limits(args.max_entries, args.max_uncompressed_bytes, args.max_ratio)
    password = None
    if args.password_file:
        password = args.password_file.read_text(encoding="utf-8").strip().encode("utf-8")
    try:
        if args.extract:
            if not args.i_understand_risk or args.destination is None:
                parser.error("extraction requires --destination and --i-understand-risk")
            report = extract_zip(args.archive, args.destination, password, limits)
        else:
            report = inspect_zip(args.archive, limits)
    except (UnsafeArchive, zipfile.BadZipFile, RuntimeError, OSError) as exc:
        report = {
            "archive": str(args.archive),
            "safe": False,
            "error": str(exc),
            "limits": asdict(limits),
        }
        exit_code = 2
    else:
        exit_code = 0
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
