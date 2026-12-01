"""Benchmark PyPI SAST against encrypted DataDog samples without executing package code."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import stat
import tempfile
import time
import zipfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from hyena_sast.pypi import Finding, referenced_extensionless_python_scripts, scan_pypi

PASSWORD = b"infected"
MAX_ARCHIVE_FILES = 100_000
MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
COPY_CHUNK_BYTES = 64 * 1024
DISCOVERY_DATE = re.compile(r"(?P<date>20\d{2}-\d{2}-\d{2})-")


class BenchmarkExtractionError(RuntimeError):
    pass


@dataclass(frozen=True)
class ExtractedSample:
    files: list[str]
    archive_files: int
    archive_bytes: int
    analyzed_bytes: int
    payload_sha256: str


def _safe_member_path(name: str) -> Path:
    if "\\" in name:
        raise BenchmarkExtractionError(f"backslash archive path is not allowed: {name!r}")
    pure = PurePosixPath(name)
    if pure.is_absolute() or not pure.parts or ".." in pure.parts:
        raise BenchmarkExtractionError(f"unsafe archive path: {name!r}")
    cleaned = [part for part in pure.parts if part not in ("", ".")]
    if not cleaned:
        raise BenchmarkExtractionError(f"empty archive path: {name!r}")
    return Path(*cleaned)


def _is_analyzable(path: Path) -> bool:
    return path.suffix.lower() in {".exe", ".py", ".pth"} or path.name in {
        "pyproject.toml",
        "setup.cfg",
    }


def _validate_entries(entries: list[zipfile.ZipInfo]) -> list[tuple[zipfile.ZipInfo, Path]]:
    if len(entries) > MAX_ARCHIVE_FILES:
        raise BenchmarkExtractionError("archive exceeds maximum file count")
    total_bytes = 0
    seen: set[Path] = set()
    validated: list[tuple[zipfile.ZipInfo, Path]] = []
    for entry in entries:
        relative = _safe_member_path(entry.filename)
        if relative in seen:
            raise BenchmarkExtractionError(f"duplicate archive path: {entry.filename!r}")
        seen.add(relative)
        mode = entry.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise BenchmarkExtractionError(f"archive links are not allowed: {entry.filename!r}")
        if entry.file_size < 0:
            raise BenchmarkExtractionError(f"negative member size: {entry.filename!r}")
        total_bytes += entry.file_size
        if total_bytes > MAX_ARCHIVE_BYTES:
            raise BenchmarkExtractionError("archive exceeds maximum unpacked size")
        validated.append((entry, relative))
    return validated


def _copy_member(
    archive: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    target: Path,
    digest: Any,
) -> int:
    written = 0
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        source = archive.open(entry, mode="r", pwd=PASSWORD)
    except (RuntimeError, NotImplementedError) as error:
        raise BenchmarkExtractionError(f"cannot decrypt {entry.filename!r}: {error}") from error
    with source, target.open("xb") as output:
        while chunk := source.read(COPY_CHUNK_BYTES):
            written += len(chunk)
            if written > entry.file_size:
                raise BenchmarkExtractionError(f"member exceeds declared size: {entry.filename!r}")
            output.write(chunk)
            digest.update(chunk)
    if written != entry.file_size:
        raise BenchmarkExtractionError(f"member size mismatch: {entry.filename!r}")
    os.chmod(target, 0o600)
    return written


def _copy_nested_archive(
    archive: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    destination: Path,
) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".nested-pypi-",
        suffix=".zip",
        dir=destination,
    )
    temporary = Path(temporary_name)
    written = 0
    try:
        try:
            source = archive.open(entry, mode="r", pwd=PASSWORD)
        except (RuntimeError, NotImplementedError) as error:
            raise BenchmarkExtractionError(
                f"cannot decrypt nested archive {entry.filename!r}: {error}"
            ) from error
        with source, os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            while chunk := source.read(COPY_CHUNK_BYTES):
                written += len(chunk)
                if written > entry.file_size:
                    raise BenchmarkExtractionError(
                        f"nested archive exceeds declared size: {entry.filename!r}"
                    )
                output.write(chunk)
        if written != entry.file_size:
            raise BenchmarkExtractionError(f"nested archive size mismatch: {entry.filename!r}")
        return temporary
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
        raise


def _nested_wrapper(
    entries: list[tuple[zipfile.ZipInfo, Path]],
) -> tuple[zipfile.ZipInfo, Path] | None:
    files = [(entry, relative) for entry, relative in entries if not entry.is_dir()]
    if len(files) != 1 or files[0][1].suffix.lower() != ".zip":
        return None
    return files[0]


def extract_analyzable(archive_path: Path, destination: Path) -> ExtractedSample:
    """Safely extract only static-analysis inputs from one encrypted sample."""

    digest = hashlib.sha256()
    extracted: list[str] = []
    analyzed_bytes = 0
    archive_files = 0
    archive_bytes = 0
    nested_temporary: Path | None = None
    try:
        with zipfile.ZipFile(archive_path) as archive:
            entries = _validate_entries(archive.infolist())
            archive_files = len(entries)
            archive_bytes = sum(entry.file_size for entry, _ in entries)
            for entry, relative in entries:
                if entry.is_dir() or not _is_analyzable(relative):
                    continue
                digest.update(relative.as_posix().encode("utf-8", errors="surrogateescape"))
                digest.update(b"\0")
                analyzed_bytes += _copy_member(archive, entry, destination / relative, digest)
                extracted.append(relative.as_posix())
            available = {relative.as_posix() for entry, relative in entries if not entry.is_dir()}
            referenced = referenced_extensionless_python_scripts(
                destination,
                extracted,
                available,
            )
            for entry, relative in entries:
                relative_text = relative.as_posix()
                if entry.is_dir() or relative_text not in referenced or relative_text in extracted:
                    continue
                digest.update(relative_text.encode("utf-8", errors="surrogateescape"))
                digest.update(b"\0")
                analyzed_bytes += _copy_member(archive, entry, destination / relative, digest)
                extracted.append(relative_text)
            wrapper = _nested_wrapper(entries) if not extracted else None
            if wrapper is not None:
                nested_temporary = _copy_nested_archive(archive, wrapper[0], destination)
        if nested_temporary is not None:
            with zipfile.ZipFile(nested_temporary) as nested:
                nested_entries = _validate_entries(nested.infolist())
                archive_files += len(nested_entries)
                archive_bytes += sum(entry.file_size for entry, _ in nested_entries)
                if archive_files > MAX_ARCHIVE_FILES:
                    raise BenchmarkExtractionError("nested archive exceeds maximum file count")
                if archive_bytes > MAX_ARCHIVE_BYTES:
                    raise BenchmarkExtractionError("nested archive exceeds maximum unpacked size")
                if _nested_wrapper(nested_entries) is not None:
                    raise BenchmarkExtractionError("nested archive depth exceeds one wrapper")
                for entry, relative in nested_entries:
                    if entry.is_dir() or not _is_analyzable(relative):
                        continue
                    digest.update(relative.as_posix().encode("utf-8", errors="surrogateescape"))
                    digest.update(b"\0")
                    analyzed_bytes += _copy_member(
                        nested,
                        entry,
                        destination / relative,
                        digest,
                    )
                    extracted.append(relative.as_posix())
                available = {
                    relative.as_posix() for entry, relative in nested_entries if not entry.is_dir()
                }
                referenced = referenced_extensionless_python_scripts(
                    destination,
                    extracted,
                    available,
                )
                for entry, relative in nested_entries:
                    relative_text = relative.as_posix()
                    if (
                        entry.is_dir()
                        or relative_text not in referenced
                        or relative_text in extracted
                    ):
                        continue
                    digest.update(relative_text.encode("utf-8", errors="surrogateescape"))
                    digest.update(b"\0")
                    analyzed_bytes += _copy_member(
                        nested,
                        entry,
                        destination / relative,
                        digest,
                    )
                    extracted.append(relative_text)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        raise BenchmarkExtractionError(f"cannot read sample archive: {error}") from error
    finally:
        if nested_temporary is not None:
            nested_temporary.unlink(missing_ok=True)
    return ExtractedSample(
        files=extracted,
        archive_files=archive_files,
        archive_bytes=archive_bytes,
        analyzed_bytes=analyzed_bytes,
        payload_sha256=digest.hexdigest(),
    )


def verdict(findings: Iterable[Finding], skipped: list[dict[str, Any]]) -> str:
    values = list(findings)
    tiers = {finding.tier for finding in values}
    if "high_confidence" in tiers:
        return "high_confidence_malicious"
    if "exfil" in tiers or "evasion" in tiers or skipped:
        return "escalate_to_dast"
    if any(finding.tier == "credential" and finding.entry_point == "build" for finding in values):
        return "escalate_to_dast"
    return "benign"


def _metadata(root: Path, archive: Path) -> dict[str, str | None]:
    relative = archive.relative_to(root)
    parts = relative.parts
    match = DISCOVERY_DATE.search(archive.name)
    return {
        "archive": relative.as_posix(),
        "category": parts[0] if parts else None,
        "package": parts[1] if len(parts) > 1 else None,
        "version": parts[2] if len(parts) > 2 else None,
        "discovery_date": match.group("date") if match else None,
    }


def analyze_archive(root: Path, archive: Path, work_root: Path) -> dict[str, Any]:
    started = time.monotonic()
    record: dict[str, Any] = _metadata(root, archive)
    with archive.open("rb") as handle:
        record["archive_sha256"] = hashlib.file_digest(handle, "sha256").hexdigest()
    try:
        with tempfile.TemporaryDirectory(prefix="pypi-sast-", dir=work_root) as temporary:
            extracted = extract_analyzable(archive, Path(temporary))
            findings, skipped = scan_pypi(Path(temporary), extracted.files)
        record.update(asdict(extracted))
        record.update(
            {
                "verdict": verdict(findings, skipped),
                "signals": sorted({finding.rule_id for finding in findings}),
                "signal_count": len(findings),
                "findings": [
                    {
                        "rule_id": finding.rule_id,
                        "tier": finding.tier,
                        "entry_point": finding.entry_point,
                        "location": finding.evidence.location,
                        "line": finding.evidence.line_start,
                        "excerpt": finding.evidence.excerpt,
                        "details": finding.details,
                    }
                    for finding in findings
                ],
                "tiers": dict(Counter(finding.tier for finding in findings)),
                "entry_points": dict(Counter(finding.entry_point for finding in findings)),
                "skipped": skipped,
                "error": None,
            }
        )
    except BenchmarkExtractionError as error:
        record.update(
            {
                "verdict": "analysis_error",
                "signals": [],
                "signal_count": 0,
                "findings": [],
                "tiers": {},
                "entry_points": {},
                "skipped": [],
                "error": str(error),
            }
        )
    record["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    return record


def _archives(root: Path, years: set[int], limit: int | None, seed: int) -> list[Path]:
    archives = sorted(root.rglob("*.zip"))
    if years:
        archives = [
            path
            for path in archives
            if (match := DISCOVERY_DATE.search(path.name)) and int(match.group("date")[:4]) in years
        ]
    if limit is not None and limit < len(archives):
        archives = random.Random(seed).sample(archives, limit)
        archives.sort()
    return archives


def _completed(output: Path) -> set[str]:
    completed: set[str] = set()
    if not output.exists():
        return completed
    with output.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            archive = value.get("archive")
            if isinstance(archive, str):
                completed.add(archive)
    return completed


def summarize(records_path: Path) -> dict[str, Any]:
    verdicts: Counter[str] = Counter()
    signals: Counter[str] = Counter()
    payloads: Counter[str] = Counter()
    elapsed = 0.0
    total = 0
    with records_path.open(encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            total += 1
            verdicts[record["verdict"]] += 1
            signals.update(record["signals"])
            payload = record.get("payload_sha256")
            if payload:
                payloads[payload] += 1
            elapsed += float(record["elapsed_ms"])
    detected = verdicts["escalate_to_dast"] + verdicts["high_confidence_malicious"]
    duplicate_samples = sum(count - 1 for count in payloads.values() if count > 1)
    return {
        "total": total,
        "detected": detected,
        "recall": detected / total if total else 0.0,
        "verdicts": dict(verdicts),
        "signals": dict(signals.most_common()),
        "unique_payloads": len(payloads),
        "duplicate_samples": duplicate_samples,
        "elapsed_seconds": elapsed / 1000,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path, help="DataDog samples/pypi directory")
    parser.add_argument("--output", required=True, type=Path, help="JSONL output under data/")
    parser.add_argument("--year", action="append", type=int, default=[])
    parser.add_argument("--limit", type=int)
    parser.add_argument("--seed", type=int, default=20260822)
    parser.add_argument("--progress", type=int, default=100)
    args = parser.parse_args()

    root = args.dataset.resolve()
    output = args.output.resolve()
    work_root = output.parent / "work"
    output.parent.mkdir(parents=True, exist_ok=True)
    work_root.mkdir(parents=True, exist_ok=True)
    selected = _archives(root, set(args.year), args.limit, args.seed)
    completed = _completed(output)
    pending = [path for path in selected if path.relative_to(root).as_posix() not in completed]
    print(f"selected={len(selected)} completed={len(completed)} pending={len(pending)}")

    with output.open("a", encoding="utf-8") as handle:
        for index, archive in enumerate(pending, 1):
            record = analyze_archive(root, archive, work_root)
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            if index % args.progress == 0 or index == len(pending):
                print(f"progress={index}/{len(pending)} archive={record['archive']}")

    summary = summarize(output)
    summary_path = output.with_suffix(".summary.json")
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
