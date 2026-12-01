"""Forward one Windows DAST run from the Linux DAST host to its KVM host.

The analysis plane talks only to the established Linux DAST host.  This module runs
there, copies one already-selected Windows artifact to the dedicated KVM host, invokes
``PyPI/dast-win`` there, copies the common ``AnalysisReport`` JSON back, and removes the
per-run remote files.

SSH credentials and host identity are deployment state, not repository state.  They
come from a root-managed JSON file on the Linux DAST host; package bytes can never
choose a destination, key, command, or output path.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

DEFAULT_CONFIG = Path("/etc/hyena-dast/windows-remote.json")
_DESTINATION = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$")
_REMOTE_TEXT = re.compile(r"^[A-Za-z0-9_./:-]+$")
_ARTIFACT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\.(whl|tar\.gz|zip)$")
_ANALYSIS_ID = re.compile(
    r"^analysis_id\s*:\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\s*$",
    re.MULTILINE,
)


class RelayError(RuntimeError):
    """The Linux-to-Windows DAST handoff could not complete safely."""


@dataclass(frozen=True, slots=True)
class RemoteWindowsHost:
    destination: str
    identity_file: Path
    known_hosts_file: Path
    runtime_root: PurePosixPath
    python: str = "/usr/bin/python3"
    port: int = 22
    domain: str = "dast-win"
    attestation: str = "/etc/dast/windows-attestation.json"
    base_image: str = "/var/lib/libvirt/images/dast-win-base.qcow2"

    @classmethod
    def from_json(cls, path: Path) -> RemoteWindowsHost:
        try:
            raw: Any = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise RelayError(f"cannot read Windows DAST relay config {path}: {error}") from error
        if not isinstance(raw, dict):
            raise RelayError(f"Windows DAST relay config {path} must be a JSON object")
        required = {"destination", "identity_file", "known_hosts_file", "runtime_root"}
        missing = sorted(required - raw.keys())
        if missing:
            raise RelayError(f"Windows DAST relay config missing: {', '.join(missing)}")
        try:
            host = cls(
                destination=str(raw["destination"]),
                identity_file=Path(str(raw["identity_file"])),
                known_hosts_file=Path(str(raw["known_hosts_file"])),
                runtime_root=PurePosixPath(str(raw["runtime_root"])),
                python=str(raw.get("python", "/usr/bin/python3")),
                port=int(raw.get("port", 22)),
                domain=str(raw.get("domain", "dast-win")),
                attestation=str(raw.get("attestation", "/etc/dast/windows-attestation.json")),
                base_image=str(
                    raw.get("base_image", "/var/lib/libvirt/images/dast-win-base.qcow2")
                ),
            )
        except (TypeError, ValueError) as error:
            raise RelayError(f"invalid Windows DAST relay config {path}: {error}") from error
        host.validate()
        return host

    def validate(self) -> None:
        if not _DESTINATION.fullmatch(self.destination):
            raise RelayError("Windows DAST destination must be an explicit user@host")
        if not self.identity_file.is_absolute() or not self.known_hosts_file.is_absolute():
            raise RelayError("Windows DAST SSH identity and known-hosts paths must be absolute")
        if not self.identity_file.is_file():
            raise RelayError(f"Windows DAST SSH identity is missing: {self.identity_file}")
        if not self.known_hosts_file.is_file():
            raise RelayError(f"Windows DAST known-hosts file is missing: {self.known_hosts_file}")
        if not 1 <= self.port <= 65535:
            raise RelayError("Windows DAST SSH port must be between 1 and 65535")
        for label, value in (
            ("runtime_root", str(self.runtime_root)),
            ("python", self.python),
            ("domain", self.domain),
            ("attestation", self.attestation),
            ("base_image", self.base_image),
        ):
            if not value.startswith("/") and label != "domain":
                raise RelayError(f"Windows DAST {label} must be an absolute path")
            if not _REMOTE_TEXT.fullmatch(value):
                raise RelayError(f"Windows DAST {label} contains unsupported characters")
        if ".." in self.runtime_root.parts:
            raise RelayError("Windows DAST runtime_root must not contain '..'")

    def ssh_base(self) -> list[str]:
        return [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-i",
            str(self.identity_file),
            "-p",
            str(self.port),
            self.destination,
        ]

    def scp_base(self) -> list[str]:
        return [
            "scp",
            "-q",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-i",
            str(self.identity_file),
            "-P",
            str(self.port),
        ]


def _run(
    argv: list[str],
    *,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RelayError(f"Windows DAST relay command failed: {error}") from error


def _require(result: subprocess.CompletedProcess[str], action: str) -> None:
    if result.returncode == 0:
        return
    detail = result.stderr[-2000:] or result.stdout[-2000:]
    raise RelayError(f"{action} failed (exit={result.returncode}): {detail}")


def relay_analysis(
    artifact: Path,
    output: Path,
    *,
    package: str,
    version: str | None,
    analysis_id: uuid.UUID,
    timeout: int,
    host: RemoteWindowsHost,
) -> None:
    """Run the artifact on ``host`` and leave only its report at ``output`` locally."""

    artifact = artifact.resolve()
    if not artifact.is_file():
        raise RelayError(f"no such Windows DAST artifact: {artifact}")
    if not _ARTIFACT_NAME.fullmatch(artifact.name):
        raise RelayError("Windows DAST artifact has an unsafe package filename")
    if timeout < 1:
        raise RelayError("Windows DAST timeout must be positive")

    run_id = str(analysis_id)
    remote_root = str(host.runtime_root).rstrip("/")
    remote_sample_dir = f"{remote_root}/samples/windows/{run_id}"
    remote_sample = f"{remote_sample_dir}/{artifact.name}"
    remote_data = f"{remote_root}/work/windows"
    remote_report = f"{remote_data}/{run_id}/report.json"
    cleanup_paths = (
        remote_sample_dir,
        f"{remote_data}/{run_id}",
        f"{remote_data}/raw/{run_id}",
    )

    active_error: BaseException | None = None
    try:
        made = _run(
            [
                *host.ssh_base(),
                "mkdir -p -- "
                + " ".join(shlex.quote(path) for path in (remote_sample_dir, remote_data)),
            ],
            timeout=30,
        )
        _require(made, "preparing Windows DAST directories")

        pushed = _run(
            [*host.scp_base(), str(artifact), f"{host.destination}:{remote_sample}"],
            timeout=max(timeout, 300),
        )
        _require(pushed, "uploading the Windows DAST artifact")

        command = [
            host.python,
            "PyPI/dast-win",
            "analyze",
            remote_sample,
            "--domain",
            host.domain,
            "--base-image",
            host.base_image,
            "--attestation",
            host.attestation,
            "--package",
            package,
            "--analysis-id",
            run_id,
        ]
        if version:
            command += ["--version", version]
        remote_command = (
            f"cd {shlex.quote(remote_root)} && "
            f"PYPI_WIN_DATA={shlex.quote(remote_data)} timeout {timeout + 60} "
            + " ".join(shlex.quote(part) for part in command)
        )
        analyzed = _run([*host.ssh_base(), remote_command], timeout=timeout + 90)
        marker = _ANALYSIS_ID.search(analyzed.stdout)
        if marker is None or marker.group(1) != run_id:
            detail = analyzed.stderr[-2000:] or analyzed.stdout[-2000:]
            raise RelayError(
                "Windows DAST host did not produce the requested report "
                f"(exit={analyzed.returncode}): {detail}"
            )

        output.parent.mkdir(parents=True, exist_ok=True)
        pulled = _run(
            [*host.scp_base(), f"{host.destination}:{remote_report}", str(output)],
            timeout=max(timeout, 300),
        )
        _require(pulled, "downloading the Windows DAST report")
        try:
            json.loads(output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise RelayError(f"Windows DAST report is not valid JSON: {error}") from error
    except BaseException as error:
        active_error = error
        raise
    finally:
        try:
            cleaned = _run(
                [
                    *host.ssh_base(),
                    "rm -rf -- " + " ".join(shlex.quote(path) for path in cleanup_paths),
                ],
                timeout=30,
            )
        except RelayError:
            if active_error is None:
                raise
        else:
            if cleaned.returncode != 0 and active_error is None:
                _require(cleaned, "cleaning Windows DAST run files")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dast-win-relay")
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--version")
    parser.add_argument("--analysis-id", type=uuid.UUID, required=True)
    parser.add_argument("--timeout", type=int, default=540)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args(argv)

    try:
        relay_analysis(
            args.artifact,
            args.out,
            package=args.package,
            version=args.version,
            analysis_id=args.analysis_id,
            timeout=args.timeout,
            host=RemoteWindowsHost.from_json(args.config),
        )
    except RelayError as error:
        print(f"dast-win-relay: {error}", file=sys.stderr)
        return 2
    print(f"[+] done: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
