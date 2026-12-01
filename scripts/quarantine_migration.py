"""Plan and perform an offline migration into a private Linux quarantine.

The command is deliberately fail-closed. Dry-run inventory never opens file contents. Execution is
allowed only on a dedicated offline Linux host with a read-only source mount, a private ext4/xfs
destination, no host/network filesystem mounts, and an explicit attestation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

EXECUTION_CONFIRMATION = "OFFLINE_LINUX_PRIVATE_DISK"
ALLOWED_DESTINATION_FILESYSTEMS = frozenset({"ext4", "xfs"})
FORBIDDEN_SHARED_FILESYSTEMS = frozenset(
    {"9p", "cifs", "drvfs", "fuseblk", "nfs", "nfs4", "overlay", "smb3"}
)
REQUIRED_ATTESTATIONS = (
    "network_disconnected",
    "windows_host_offline",
    "source_mount_read_only",
    "destination_private_disk",
    "destination_encrypted",
    "host_shares_absent",
)


class MigrationSafetyError(RuntimeError):
    """Raised when a fail-closed migration requirement is not met."""


@dataclass(frozen=True)
class MigrationLimits:
    max_files: int = 100_000
    max_total_bytes: int = 50 * 1024**3
    max_file_bytes: int = 2 * 1024**3


@dataclass(frozen=True)
class InventoryEntry:
    relative_path: str
    size_bytes: int


@dataclass(frozen=True)
class MigrationPlan:
    source_label: str
    file_count: int
    total_bytes: int
    destination_empty: bool
    content_read: bool = False


@dataclass(frozen=True)
class MountInfo:
    target: str
    source: str
    filesystem: str
    options: frozenset[str]


def _resolved_directory(path: Path, *, label: str) -> Path:
    if not path.is_absolute():
        raise MigrationSafetyError(f"{label} must be an absolute path")
    if path.is_symlink():
        raise MigrationSafetyError(f"{label} must not be a symlink")
    resolved = path.resolve(strict=True)
    if not resolved.is_dir():
        raise MigrationSafetyError(f"{label} must be a directory")
    return resolved


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


def inventory_regular_files(source: Path, limits: MigrationLimits) -> list[InventoryEntry]:
    """Return metadata-only inventory while rejecting links and special files."""

    source = _resolved_directory(source, label="source")
    entries: list[InventoryEntry] = []
    total_bytes = 0

    for root, directory_names, file_names in os.walk(source, followlinks=False):
        root_path = Path(root)
        for directory_name in directory_names:
            candidate = root_path / directory_name
            if candidate.is_symlink():
                raise MigrationSafetyError("source contains a symlinked directory")

        for file_name in file_names:
            candidate = root_path / file_name
            metadata = candidate.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                raise MigrationSafetyError("source contains a symlinked file")
            if not stat.S_ISREG(metadata.st_mode):
                raise MigrationSafetyError("source contains a non-regular file")
            if metadata.st_nlink != 1:
                raise MigrationSafetyError("source contains a hard-linked file")
            if metadata.st_size > limits.max_file_bytes:
                raise MigrationSafetyError("source file exceeds the per-file limit")

            relative = candidate.relative_to(source)
            if any(part in {"", ".", ".."} for part in relative.parts):
                raise MigrationSafetyError("source contains an unsafe relative path")
            entries.append(InventoryEntry(relative.as_posix(), metadata.st_size))
            total_bytes += metadata.st_size
            if len(entries) > limits.max_files:
                raise MigrationSafetyError("source exceeds the file-count limit")
            if total_bytes > limits.max_total_bytes:
                raise MigrationSafetyError("source exceeds the total-size limit")

    return entries


def plan_migration(source: Path, destination: Path, limits: MigrationLimits) -> MigrationPlan:
    source = _resolved_directory(source, label="source")
    destination = _resolved_directory(destination, label="destination")
    if _paths_overlap(source, destination):
        raise MigrationSafetyError("source and destination must not overlap")

    entries = inventory_regular_files(source, limits)
    destination_empty = next(destination.iterdir(), None) is None
    if not destination_empty:
        raise MigrationSafetyError("destination must be empty before migration")
    return MigrationPlan(
        source_label=source.name,
        file_count=len(entries),
        total_bytes=sum(entry.size_bytes for entry in entries),
        destination_empty=True,
    )


def validate_attestation(payload: dict[str, Any]) -> None:
    if payload.get("template") is True:
        raise MigrationSafetyError("example attestation must be copied and completed")
    if payload.get("environment") != "offline-dedicated-linux":
        raise MigrationSafetyError("attestation environment is not offline-dedicated-linux")
    for field in REQUIRED_ATTESTATIONS:
        if payload.get(field) is not True:
            raise MigrationSafetyError(f"attestation field {field} must be true")
    if payload.get("destination_filesystem") not in ALLOWED_DESTINATION_FILESYSTEMS:
        raise MigrationSafetyError("destination filesystem must be ext4 or xfs")
    if not isinstance(payload.get("approved_by"), str) or not payload["approved_by"].strip():
        raise MigrationSafetyError("attestation approved_by is required")
    approved_at = payload.get("approved_at")
    if not isinstance(approved_at, str) or not approved_at.strip():
        raise MigrationSafetyError("attestation approved_at is required")
    try:
        datetime.fromisoformat(approved_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise MigrationSafetyError("attestation approved_at must be ISO-8601") from error
    if payload.get("retention_decision") != "retain-source-until-verified":
        raise MigrationSafetyError("source retention must remain enabled until verification")


def _runtime_rejection_reason() -> str | None:
    if platform.system() != "Linux":
        return "execution requires Linux"
    release = platform.release().lower()
    if "microsoft" in release or "wsl" in release:
        return "execution is forbidden under WSL"
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return "execution is forbidden inside a container"
    return None


def _assert_network_offline() -> None:
    interfaces = Path("/sys/class/net")
    for interface in interfaces.iterdir():
        if interface.name == "lo":
            continue
        state = (interface / "operstate").read_text(encoding="ascii").strip()
        if state == "up":
            raise MigrationSafetyError(f"network interface {interface.name} is up")


def _find_mount(path: Path) -> MountInfo:
    result = subprocess.run(
        ["findmnt", "--json", "--target", str(path), "--output", "TARGET,SOURCE,FSTYPE,OPTIONS"],
        check=True,
        capture_output=True,
        text=True,
    )
    filesystems = json.loads(result.stdout).get("filesystems", [])
    if len(filesystems) != 1:
        raise MigrationSafetyError("could not resolve exactly one mount for path")
    item = filesystems[0]
    return MountInfo(
        target=str(item["target"]),
        source=str(item["source"]),
        filesystem=str(item["fstype"]).lower(),
        options=frozenset(str(item["options"]).split(",")),
    )


def _assert_no_shared_mounts() -> None:
    result = subprocess.run(
        ["findmnt", "--json", "--output", "TARGET,FSTYPE"],
        check=True,
        capture_output=True,
        text=True,
    )
    for item in json.loads(result.stdout).get("filesystems", []):
        filesystem = str(item.get("fstype", "")).lower()
        target = str(item.get("target", ""))
        if filesystem in FORBIDDEN_SHARED_FILESYSTEMS:
            raise MigrationSafetyError(f"forbidden shared filesystem is mounted at {target}")


def _block_ancestry(device: str) -> list[tuple[str, str]]:
    normalized_device = device.split("[", maxsplit=1)[0]
    if not normalized_device.startswith("/dev/"):
        raise MigrationSafetyError("mount source must be a local block device")
    result = subprocess.run(
        [
            "lsblk",
            "--noheadings",
            "--paths",
            "--inverse",
            "--output",
            "PATH,TYPE",
            normalized_device,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    ancestry = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 2:
            ancestry.append((fields[0], fields[1]))
    if not ancestry:
        raise MigrationSafetyError("could not resolve block-device ancestry")
    return ancestry


def _physical_disk(ancestry: list[tuple[str, str]]) -> str:
    disks = {path for path, device_type in ancestry if device_type == "disk"}
    if len(disks) != 1:
        raise MigrationSafetyError("path must resolve to exactly one physical disk")
    return next(iter(disks))


def assert_execution_environment(source: Path, destination: Path) -> None:
    rejection = _runtime_rejection_reason()
    if rejection:
        raise MigrationSafetyError(rejection)
    _assert_network_offline()
    _assert_no_shared_mounts()

    source_mount = _find_mount(source)
    destination_mount = _find_mount(destination)
    if "ro" not in source_mount.options:
        raise MigrationSafetyError("source mount must be read-only")
    if "rw" not in destination_mount.options:
        raise MigrationSafetyError("destination mount must be read-write")
    if destination_mount.filesystem not in ALLOWED_DESTINATION_FILESYSTEMS:
        raise MigrationSafetyError("destination mount must use ext4 or xfs")
    source_ancestry = _block_ancestry(source_mount.source)
    destination_ancestry = _block_ancestry(destination_mount.source)
    if _physical_disk(source_ancestry) == _physical_disk(destination_ancestry):
        raise MigrationSafetyError("source and destination must use different physical disks")
    if not any(device_type == "crypt" for _, device_type in destination_ancestry):
        raise MigrationSafetyError("destination must use an encrypted block device")


def _stream_to_blob(source_file: Path, blob_root: Path) -> tuple[str, int]:
    partial = blob_root / f".{uuid.uuid4().hex}.partial"
    digest = hashlib.sha256()
    size_bytes = 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(source_file, flags)
    with os.fdopen(descriptor, "rb") as source_handle, partial.open("xb") as destination_handle:
        while chunk := source_handle.read(1024 * 1024):
            digest.update(chunk)
            size_bytes += len(chunk)
            destination_handle.write(chunk)
        destination_handle.flush()
        os.fsync(destination_handle.fileno())

    content_hash = digest.hexdigest()
    destination = blob_root / content_hash[:2] / content_hash
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.link(partial, destination)
        destination.chmod(0o400)
    except FileExistsError as error:
        if destination.stat().st_size != size_bytes:
            raise MigrationSafetyError(
                "existing content-addressed blob has an invalid size"
            ) from error
    finally:
        partial.unlink(missing_ok=True)
    return content_hash, size_bytes


def execute_migration(source: Path, destination: Path, plan: MigrationPlan) -> Path:
    if next(destination.iterdir(), None) is not None:
        raise MigrationSafetyError("destination changed after dry-run planning")
    blob_root = destination / "blobs" / "sha256"
    manifest_root = destination / "manifests"
    blob_root.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest_root.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest_partial = manifest_root / f".{uuid.uuid4().hex}.partial"
    manifest_final = manifest_root / f"migration-{uuid.uuid4().hex}.jsonl"

    migrated_count = 0
    migrated_bytes = 0
    with manifest_partial.open("x", encoding="utf-8", newline="\n") as manifest:
        for entry in inventory_regular_files(
            source,
            MigrationLimits(max_files=plan.file_count, max_total_bytes=plan.total_bytes),
        ):
            content_hash, size_bytes = _stream_to_blob(source / entry.relative_path, blob_root)
            record = {
                "relative_path": entry.relative_path,
                "size_bytes": size_bytes,
                "sha256": content_hash,
            }
            manifest.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            migrated_count += 1
            migrated_bytes += size_bytes
        manifest.flush()
        os.fsync(manifest.fileno())

    if migrated_count != plan.file_count or migrated_bytes != plan.total_bytes:
        raise MigrationSafetyError("migrated content does not match the dry-run plan")
    manifest_partial.replace(manifest_final)
    manifest_final.chmod(0o400)
    return manifest_final


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--plan-output", type=Path)
    parser.add_argument("--attestation", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm")
    parser.add_argument("--max-files", type=int, default=MigrationLimits.max_files)
    parser.add_argument("--max-total-bytes", type=int, default=MigrationLimits.max_total_bytes)
    parser.add_argument("--max-file-bytes", type=int, default=MigrationLimits.max_file_bytes)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.execute:
        rejection = _runtime_rejection_reason()
        if rejection:
            raise MigrationSafetyError(rejection)
        if args.confirm != EXECUTION_CONFIRMATION:
            raise MigrationSafetyError("exact execution confirmation is required")
        if args.attestation is None:
            raise MigrationSafetyError("attestation is required for execution")
        attestation = json.loads(args.attestation.read_text(encoding="utf-8"))
        if not isinstance(attestation, dict):
            raise MigrationSafetyError("attestation must be a JSON object")
        validate_attestation(attestation)
        assert_execution_environment(args.source, args.destination)

    limits = MigrationLimits(args.max_files, args.max_total_bytes, args.max_file_bytes)
    plan = plan_migration(args.source, args.destination, limits)
    plan_json = json.dumps(asdict(plan), ensure_ascii=False, indent=2, sort_keys=True)
    if args.plan_output:
        args.plan_output.write_text(plan_json + "\n", encoding="utf-8")
    print(plan_json)

    if not args.execute:
        return 0
    manifest = execute_migration(args.source, args.destination, plan)
    print(json.dumps({"status": "migrated", "manifest": str(manifest)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MigrationSafetyError as error:
        print(json.dumps({"status": "blocked", "reason": str(error)}), file=sys.stderr)
        raise SystemExit(2) from error
