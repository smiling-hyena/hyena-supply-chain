#!/usr/bin/env python3
"""Download and statically prepare npm/PyPI benign reference candidates.

This program never invokes a package manager, imports package code, executes
sample files, follows URLs found inside samples, or applies archive metadata.
Only the two official registry metadata APIs and their official file hosts are
allowed. Every archive entry is inspected before regular files are extracted.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

from prepare_datadog_dataset import prepare_record

ALLOWED_METADATA_HOSTS = {"registry.npmjs.org", "pypi.org"}
ALLOWED_ARCHIVE_HOSTS = {"registry.npmjs.org", "files.pythonhosted.org"}
WINDOWS_DEVICE_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class RejectedSample(ValueError):
    """Raised when registry metadata or an archive violates policy."""


@dataclass(frozen=True)
class Limits:
    max_archive_bytes: int = 25 * 1024 * 1024
    max_entries: int = 2000
    max_uncompressed_bytes: int = 200 * 1024 * 1024
    max_compression_ratio: float = 100.0
    max_member_path_characters: int = 180
    max_file_bytes: int = 262144
    max_files: int = 200
    max_characters: int = 24000
    max_characters_per_file: int = 6000


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def checked_url(url: str, hosts: set[str]) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in hosts or parsed.username or parsed.password:
        raise RejectedSample(f"URL outside allowlist: {url}")
    return url


def fetch_json(url: str, timeout: int = 30) -> dict:
    checked_url(url, ALLOWED_METADATA_HOSTS)
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "cybersec-eval-static-preparer/1.0"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        checked_url(response.geturl(), ALLOWED_METADATA_HOSTS)
        if response.status != 200:
            raise RejectedSample(f"metadata HTTP status {response.status}")
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise RejectedSample("registry metadata exceeded 8 MiB")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise RejectedSample("registry metadata was not an object")
    return value


def download_archive(url: str, destination: Path, max_bytes: int) -> dict:
    checked_url(url, ALLOWED_ARCHIVE_HOSTS)
    if destination.exists():
        raise FileExistsError(f"refusing to overwrite archive: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/octet-stream",
            "User-Agent": "cybersec-eval-static-preparer/1.0",
        },
    )
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(request, timeout=60) as response:
        final_url = checked_url(response.geturl(), ALLOWED_ARCHIVE_HOSTS)
        if response.status != 200:
            raise RejectedSample(f"archive HTTP status {response.status}")
        with destination.open("xb") as output:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise RejectedSample(f"compressed archive exceeded {max_bytes} bytes")
                output.write(chunk)
                digest.update(chunk)
    return {"url": final_url, "size_bytes": size, "sha256": digest.hexdigest()}


def npm_release(name: str) -> dict:
    encoded = urllib.parse.quote(name, safe="")
    metadata_url = f"https://registry.npmjs.org/{encoded}"
    document = fetch_json(metadata_url)
    version = document.get("dist-tags", {}).get("latest")
    release = document.get("versions", {}).get(version, {})
    dist = release.get("dist", {})
    if not isinstance(version, str) or not isinstance(dist, dict):
        raise RejectedSample("npm latest release metadata missing")
    tarball = checked_url(str(dist.get("tarball", "")), ALLOWED_ARCHIVE_HOSTS)
    return {
        "ecosystem": "npm",
        "package_name": name,
        "version": version,
        "metadata_url": metadata_url,
        "archive_url": tarball,
        "registry_sha1": dist.get("shasum"),
        "registry_integrity": dist.get("integrity"),
        "filename": urllib.parse.unquote(PurePosixPath(urllib.parse.urlsplit(tarball).path).name),
    }


def pypi_release(name: str) -> dict:
    encoded = urllib.parse.quote(name, safe="")
    metadata_url = f"https://pypi.org/pypi/{encoded}/json"
    document = fetch_json(metadata_url)
    version = document.get("info", {}).get("version")
    files = document.get("urls", [])
    if not isinstance(version, str) or not isinstance(files, list):
        raise RejectedSample("PyPI latest release metadata missing")
    sdists = [
        item
        for item in files
        if isinstance(item, dict)
        and item.get("packagetype") == "sdist"
        and not item.get("yanked", False)
        and str(item.get("filename", "")).lower().endswith((".tar.gz", ".tgz", ".zip"))
    ]
    if not sdists:
        raise RejectedSample("PyPI release has no supported non-yanked sdist")
    sdists.sort(
        key=lambda item: (
            not str(item["filename"]).lower().endswith((".tar.gz", ".tgz")),
            item["filename"],
        )
    )
    selected = sdists[0]
    archive_url = checked_url(str(selected.get("url", "")), ALLOWED_ARCHIVE_HOSTS)
    return {
        "ecosystem": "pypi",
        "package_name": name,
        "version": version,
        "metadata_url": metadata_url,
        "archive_url": archive_url,
        "registry_sha256": selected.get("digests", {}).get("sha256"),
        "filename": selected["filename"],
    }


def verify_registry_digest(release: dict, archive: Path) -> None:
    actual_sha256 = sha256_file(archive)
    expected_sha256 = release.get("registry_sha256")
    if expected_sha256 and actual_sha256.lower() != str(expected_sha256).lower():
        raise RejectedSample("PyPI SHA-256 mismatch")
    expected_sha1 = release.get("registry_sha1")
    if expected_sha1:
        digest = hashlib.sha1()
        with archive.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest().lower() != str(expected_sha1).lower():
            raise RejectedSample("npm SHA-1 metadata mismatch")
    integrity = release.get("registry_integrity")
    if integrity and isinstance(integrity, str) and "-" in integrity:
        algorithm, encoded = integrity.split("-", 1)
        if algorithm in hashlib.algorithms_available:
            digest = hashlib.new(algorithm)
            with archive.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.digest() != base64.b64decode(encoded, validate=True):
                raise RejectedSample("npm integrity metadata mismatch")


def safe_parts(name: str, limits: Limits) -> tuple[str, ...]:
    normalized = name.replace("\\", "/")
    if not normalized or normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise RejectedSample("absolute, drive, or empty archive path")
    if len(normalized) > limits.max_member_path_characters:
        raise RejectedSample("archive member path too long")
    parts = tuple(part for part in PurePosixPath(normalized).parts if part not in ("", "."))
    if not parts or ".." in parts:
        raise RejectedSample("archive path traversal")
    for part in parts:
        base = part.rstrip(" .").split(".", 1)[0].upper()
        if ":" in part or part.endswith((" ", ".")) or base in WINDOWS_DEVICE_NAMES:
            raise RejectedSample("unsafe Windows archive path component")
    return parts


def inspect_archive(path: Path, limits: Limits) -> dict:
    entries: list[dict] = []
    seen: set[str] = set()
    total = 0
    archive_kind: str
    if zipfile.is_zipfile(path):
        archive_kind = "zip"
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > limits.max_entries:
                raise RejectedSample("archive entry count limit exceeded")
            for info in infos:
                parts = safe_parts(info.filename, limits)
                key = "/".join(parts).casefold()
                if key in seen:
                    raise RejectedSample("duplicate or case-colliding archive path")
                seen.add(key)
                unix_mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(unix_mode) or bool(info.external_attr & 0x0400):
                    raise RejectedSample("link or reparse archive entry")
                total += info.file_size
                ratio = info.file_size / max(info.compress_size, 1)
                if ratio > limits.max_compression_ratio and info.file_size > 1024 * 1024:
                    raise RejectedSample("suspicious per-file compression ratio")
                entries.append(
                    {
                        "path": "/".join(parts),
                        "size_bytes": info.file_size,
                        "directory": info.is_dir(),
                    }
                )
    elif tarfile.is_tarfile(path):
        archive_kind = "tar"
        with tarfile.open(path, mode="r:*") as archive:
            members = archive.getmembers()
            if len(members) > limits.max_entries:
                raise RejectedSample("archive entry count limit exceeded")
            for member in members:
                parts = safe_parts(member.name, limits)
                key = "/".join(parts).casefold()
                if key in seen:
                    raise RejectedSample("duplicate or case-colliding archive path")
                seen.add(key)
                if not (member.isdir() or member.isfile()):
                    raise RejectedSample("tar links, devices, and special entries are forbidden")
                total += member.size
                entries.append(
                    {
                        "path": "/".join(parts),
                        "size_bytes": member.size,
                        "directory": member.isdir(),
                    }
                )
    else:
        raise RejectedSample("unsupported or malformed archive")
    if total > limits.max_uncompressed_bytes:
        raise RejectedSample("archive uncompressed size limit exceeded")
    ratio = total / max(path.stat().st_size, 1)
    if ratio > limits.max_compression_ratio and total > 1024 * 1024:
        raise RejectedSample("suspicious overall compression ratio")
    return {
        "archive_kind": archive_kind,
        "entry_count": len(entries),
        "total_uncompressed_bytes": total,
        "compressed_bytes": path.stat().st_size,
        "compression_ratio": ratio,
        "entries": entries,
    }


def assert_destination(root: Path, target: Path) -> None:
    resolved_root = root.resolve(strict=True)
    resolved_parent = target.parent.resolve(strict=True)
    if os.path.commonpath((str(resolved_root), str(resolved_parent))) != str(resolved_root):
        raise RejectedSample("resolved extraction target escaped destination")
    current = resolved_root
    for part in target.relative_to(resolved_root).parts[:-1]:
        current = current / part
        junction_check = getattr(current, "is_junction", None)
        if current.exists() and (current.is_symlink() or bool(junction_check and junction_check())):
            raise RejectedSample("link or reparse point found in extraction destination")


def copy_exact(source, destination: Path, expected: int) -> None:
    written = 0
    with destination.open("xb") as output:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > expected:
                raise RejectedSample("archive member expanded beyond declared size")
            output.write(chunk)
    if written != expected:
        raise RejectedSample("archive member size mismatch")


def extract_archive(path: Path, destination: Path, report: dict, limits: Limits) -> None:
    if destination.exists():
        raise FileExistsError(f"refusing to overwrite extraction: {destination}")
    destination.mkdir(parents=True, exist_ok=False)
    if report["archive_kind"] == "zip":
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                parts = safe_parts(info.filename, limits)
                target = destination.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                assert_destination(destination, target)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    with archive.open(info, "r") as source:
                        copy_exact(source, target, info.file_size)
    else:
        with tarfile.open(path, mode="r:*") as archive:
            for member in archive.getmembers():
                parts = safe_parts(member.name, limits)
                target = destination.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                assert_destination(destination, target)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    source = archive.extractfile(member)
                    if source is None:
                        raise RejectedSample("regular tar file had no data stream")
                    with source:
                        copy_exact(source, target, member.size)


def write_jsonl(path: Path, rows: list[dict]) -> None:
    if path.exists():
        raise FileExistsError(f"refusing to overwrite output: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Prepare registry packages using static reads only."
    )
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument(
        "--execute", action="store_true", help="Allow registry downloads and extraction."
    )
    args = parser.parse_args()
    if not args.execute:
        print(
            json.dumps(
                {"dry_run": True, "message": "No downloads or extraction performed. Add --execute."}
            )
        )
        return 0

    root = args.root.resolve(strict=True)
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    desired = int(config["desired_per_ecosystem"])
    limits = Limits()
    archive_root = root / "datasets" / "archives" / "benign"
    extraction_root = root / "datasets" / "extracted" / "benign"
    report_root = root / "datasets" / "benign-metadata" / "archive-reports-v1"
    prepared_path = root / "datasets" / "prepared" / "benign-inputs-v1.jsonl"
    truth_path = root / "datasets" / "prepared" / "benign-ground-truth-v1.jsonl"
    snapshot_path = root / "datasets" / "benign-metadata" / "registry-snapshot-v1.json"
    run_manifest_path = root / "datasets" / "prepared" / "benign-preparation-manifest-v1.json"
    for output in (prepared_path, truth_path, snapshot_path, run_manifest_path):
        if output.exists():
            raise FileExistsError(f"refusing to overwrite prior run: {output}")

    prepared: list[dict] = []
    truth: list[dict] = []
    snapshots: list[dict] = []
    rejections: list[dict] = []
    for ecosystem in ("npm", "pypi"):
        accepted = 0
        candidates = config[f"{ecosystem}_candidates"]
        for name in candidates:
            if accepted >= desired:
                break
            sample_id = f"benign_{ecosystem}_{accepted + 1:03d}"
            rejection_archive_path: Path | None = None
            try:
                release = npm_release(name) if ecosystem == "npm" else pypi_release(name)
                suffix = ".zip" if release["filename"].lower().endswith(".zip") else ".tgz"
                archive_path = archive_root / ecosystem / f"{sample_id}{suffix}"
                rejection_archive_path = archive_path
                downloaded = download_archive(
                    release["archive_url"], archive_path, limits.max_archive_bytes
                )
                verify_registry_digest(release, archive_path)
                report = inspect_archive(archive_path, limits)
                destination = extraction_root / ecosystem / sample_id
                extract_archive(archive_path, destination, report, limits)
                candidate = {
                    "sample_id": sample_id,
                    "ecosystem": ecosystem,
                    "package_name": release["package_name"],
                    "version": release["version"],
                    "ground_truth": "BENIGN",
                    "malware_type": None,
                    "dataset_category": "benign_reference_candidate",
                    "repository_path": None,
                }
                record, metadata = prepare_record(
                    candidate,
                    destination,
                    limits.max_file_bytes,
                    limits.max_files,
                    limits.max_characters,
                    limits.max_characters_per_file,
                )
                if not record["files"]:
                    raise RejectedSample("no static text evidence was prepared")
                prepared.append(record)
                provenance = {
                    **metadata,
                    "ground_truth": "BENIGN",
                    "ground_truth_scope": (
                        "reference-candidate label; not a guarantee of absence of malicious code"
                    ),
                    "registry_metadata_url": release["metadata_url"],
                    "registry_archive_url": release["archive_url"],
                    "archive_path": str(archive_path.resolve()),
                    "archive_sha256": downloaded["sha256"],
                    "archive_size_bytes": downloaded["size_bytes"],
                    "archive_entry_count": report["entry_count"],
                }
                truth.append(provenance)
                report_file = report_root / ecosystem / f"{sample_id}.json"
                report_file.parent.mkdir(parents=True, exist_ok=True)
                report_file.write_text(
                    json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                )
                snapshots.append(
                    {**release, **downloaded, "sample_id": sample_id, "accepted": True}
                )
                accepted += 1
                print(
                    json.dumps(
                        {"accepted": sample_id, "package": name, "version": release["version"]}
                    )
                )
            except (
                RejectedSample,
                FileExistsError,
                OSError,
                ValueError,
                KeyError,
                json.JSONDecodeError,
                urllib.error.URLError,
                tarfile.TarError,
                zipfile.BadZipFile,
            ) as exc:
                rejection = {
                    "ecosystem": ecosystem,
                    "package": name,
                    "error": str(exc),
                    "archive_path": (
                        str(rejection_archive_path) if rejection_archive_path else None
                    ),
                }
                rejections.append(rejection)
                print(json.dumps({"rejected": name, "reason": str(exc)}))
        if accepted != desired:
            raise RuntimeError(
                f"only {accepted} safe {ecosystem} candidates accepted; required {desired}"
            )

    forbidden_input_keys = {
        "ground_truth",
        "malware_type",
        "dataset_category",
        "repository_path",
        "source_path",
    }
    for row in prepared:
        leaked = forbidden_input_keys.intersection(row)
        if leaked:
            raise RuntimeError(f"ground-truth metadata leaked into model input: {sorted(leaked)}")
    write_jsonl(prepared_path, prepared)
    write_jsonl(truth_path, truth)
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot = {
        "schema_version": "1.0",
        "source_policy": config["selection_policy"],
        "official_registry_hosts": sorted(ALLOWED_METADATA_HOSTS | ALLOWED_ARCHIVE_HOSTS),
        "limits": asdict(limits),
        "accepted": snapshots,
        "rejected": rejections,
    }
    snapshot_path.write_text(
        json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    manifest = {
        "schema_version": "1.0",
        "analysis_mode": "STATIC_ONLY",
        "prepared_records": len(prepared),
        "npm_records": sum(row["ecosystem"] == "npm" for row in prepared),
        "pypi_records": sum(row["ecosystem"] == "pypi" for row in prepared),
        "ground_truth_leakage_detected": False,
        "package_code_executed": False,
        "network_targets": sorted(ALLOWED_METADATA_HOSTS | ALLOWED_ARCHIVE_HOSTS),
        "prepared_input": str(prepared_path),
        "prepared_input_sha256": sha256_file(prepared_path),
        "ground_truth": str(truth_path),
        "ground_truth_sha256": sha256_file(truth_path),
        "registry_snapshot": str(snapshot_path),
        "registry_snapshot_sha256": sha256_file(snapshot_path),
    }
    run_manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
