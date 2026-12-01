"""How the executors reach the analysis VM: run a command, push a file, pull results.

The DAST runtime needs Linux with Docker and gVisor, which the orchestrator host does
not have. Until now the only way across was the multipass CLI, which is a local
hypervisor front end: a cloud VM has no multipass daemon in front of it, so the same
three operations have to be able to go over ssh and scp.

Only the crossing changes. What runs on the far side, what is staged, and what is
copied back are properties of the runtime and stay where they were reviewed.

Two things this deliberately does not do:

* **It does not weaken host key checking.** The far side executes malicious packages
  on our instruction; a machine that can answer in its place is not a machine this
  should talk to. ``StrictHostKeyChecking`` is left at the caller's ssh configuration.
* **It does not fall back.** If the configured transport cannot reach the VM the run
  fails as a run. Silently trying the other one would make "which machine executed
  this package" unanswerable after the fact.
"""

from __future__ import annotations

import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

TRANSPORT_VARIABLE = "HYENA_DAST_TRANSPORT"
SSH_DESTINATION_VARIABLE = "HYENA_DAST_SSH_DESTINATION"
SSH_IDENTITY_VARIABLE = "HYENA_DAST_SSH_IDENTITY"
SSH_PORT_VARIABLE = "HYENA_DAST_SSH_PORT"

MULTIPASS = "multipass"
SSH = "ssh"


class VmTransport(Protocol):
    """The analysis VM, reduced to what an executor does with it."""

    @property
    def target(self) -> str:
        """What to call the far side in a message."""
        ...

    def exec(
        self, script: str, *, timeout: float | None = None, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run ``script`` with bash on the VM.

        ``stdin_text`` is for secrets: it reaches the script on standard input, so it
        is never part of a command line on either machine (``ps`` shows arguments).
        """
        ...

    def push(self, local_path: Path, remote_path: str) -> None: ...

    def pull_file(self, remote_path: str, local_path: Path) -> None: ...

    def pull_dir(self, remote_path: str, local_parent: Path) -> None: ...


@dataclass(frozen=True, slots=True)
class MultipassVmTransport:
    """The local analysis VM, reached through the multipass CLI.

    Two Windows-only quirks, found by running this against the VM rather than
    assuming the docs' Unix examples translate:

    1. multipass's own ``name:path`` prefix syntax collides with a Windows drive
       letter, so an absolute destination makes it think both source and destination
       name an instance. A bare relative name with ``cwd`` set avoids the colon.
    2. its sftp transfer chmods each file to the source's POSIX bits after writing,
       which NTFS does not support -- one "cannot set permissions" line per file and
       a non-zero exit even though every byte landed. So the result is checked by the
       file or directory existing, not by the exit code.
    """

    vm_name: str

    @property
    def target(self) -> str:
        return self.vm_name

    def exec(
        self, script: str, *, timeout: float | None = None, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["multipass", "exec", self.vm_name, "--", "bash", "-c", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            input=stdin_text,
        )

    def push(self, local_path: Path, remote_path: str) -> None:
        subprocess.run(
            ["multipass", "transfer", str(local_path), f"{self.vm_name}:{remote_path}"],
            check=True,
            capture_output=True,
            text=True,
        )

    def pull_file(self, remote_path: str, local_path: Path) -> None:
        local_path.parent.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(
            ["multipass", "transfer", f"{self.vm_name}:{remote_path}", local_path.name],
            cwd=local_path.parent,
            capture_output=True,
            text=True,
        )
        if not local_path.is_file():
            raise RuntimeError(
                f"multipass transfer did not produce {local_path} "
                f"(exit={result.returncode}): {result.stderr[-500:]}"
            )

    def pull_dir(self, remote_path: str, local_parent: Path) -> None:
        local_parent.mkdir(parents=True, exist_ok=True)
        remote_basename = PurePosixPath(remote_path).name
        result = subprocess.run(
            ["multipass", "transfer", "-r", f"{self.vm_name}:{remote_path}", local_parent.name],
            cwd=local_parent.parent,
            capture_output=True,
            text=True,
        )
        if not (local_parent / remote_basename).is_dir():
            raise RuntimeError(
                f"multipass transfer did not produce {local_parent / remote_basename} "
                f"(exit={result.returncode}): {result.stderr[-500:]}"
            )


@dataclass(frozen=True, slots=True)
class SshVmTransport:
    """A VM reached over ssh and scp, which is every VM not on this machine."""

    destination: str
    identity_file: Path | None = None
    port: int | None = None

    @property
    def target(self) -> str:
        return self.destination

    def _shared(self) -> list[str]:
        """Flags both tools spell the same. The port is not one of them: ssh takes
        ``-p`` and scp takes ``-P``, so each caller adds its own."""

        if self.identity_file is None:
            return []
        return ["-i", str(self.identity_file)]

    def exec(
        self, script: str, *, timeout: float | None = None, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        command = ["ssh", *self._shared()]
        if self.port is not None:
            command += ["-p", str(self.port)]
        command += [self.destination, "bash", "-c", shlex.quote(script)]
        return subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, input=stdin_text
        )

    def _scp(self, *arguments: str, recursive: bool = False) -> subprocess.CompletedProcess[str]:
        command = ["scp", *self._shared()]
        if recursive:
            command.append("-r")
        if self.port is not None:
            command += ["-P", str(self.port)]
        command += list(arguments)
        return subprocess.run(command, capture_output=True, text=True)

    def push(self, local_path: Path, remote_path: str) -> None:
        result = self._scp(str(local_path), f"{self.destination}:{remote_path}")
        if result.returncode != 0:
            raise RuntimeError(
                f"scp to {self.destination}:{remote_path} failed "
                f"(exit={result.returncode}): {result.stderr[-500:]}"
            )

    def pull_file(self, remote_path: str, local_path: Path) -> None:
        local_path.parent.mkdir(parents=True, exist_ok=True)
        result = self._scp(f"{self.destination}:{remote_path}", str(local_path))
        if not local_path.is_file():
            raise RuntimeError(
                f"scp did not produce {local_path} "
                f"(exit={result.returncode}): {result.stderr[-500:]}"
            )

    def pull_dir(self, remote_path: str, local_parent: Path) -> None:
        local_parent.mkdir(parents=True, exist_ok=True)
        remote_basename = PurePosixPath(remote_path).name
        result = self._scp(f"{self.destination}:{remote_path}", str(local_parent), recursive=True)
        if not (local_parent / remote_basename).is_dir():
            raise RuntimeError(
                f"scp did not produce {local_parent / remote_basename} "
                f"(exit={result.returncode}): {result.stderr[-500:]}"
            )


def transport_from_env(vm_name: str) -> VmTransport:
    """Build the configured transport, refusing a half-configured one.

    ``HYENA_DAST_TRANSPORT`` defaults to multipass, so an unset environment keeps the
    local analysis VM working exactly as before. Asking for ssh without naming a
    destination is an error rather than a fallback: a run that quietly went to the
    local VM when it was meant to go to the cloud one is a result nobody can place.
    """

    choice = os.getenv(TRANSPORT_VARIABLE, MULTIPASS).strip().casefold()
    if choice == MULTIPASS:
        return MultipassVmTransport(vm_name=vm_name)
    if choice != SSH:
        raise ValueError(f"{TRANSPORT_VARIABLE} must be {MULTIPASS!r} or {SSH!r}, got {choice!r}")

    destination = os.getenv(SSH_DESTINATION_VARIABLE, "").strip()
    if not destination:
        raise ValueError(f"{SSH_DESTINATION_VARIABLE} is required when the transport is ssh")
    identity = os.getenv(SSH_IDENTITY_VARIABLE, "").strip()
    raw_port = os.getenv(SSH_PORT_VARIABLE, "").strip()
    try:
        port = int(raw_port) if raw_port else None
    except ValueError as error:
        raise ValueError(f"{SSH_PORT_VARIABLE} must be a port number") from error
    return SshVmTransport(
        destination=destination,
        identity_file=Path(identity) if identity else None,
        port=port,
    )
