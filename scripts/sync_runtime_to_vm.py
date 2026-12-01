"""Copy the DAST runtimes from this repository onto the analysis VM.

The npm and PyPI runtimes live in ``modules/dast/runtime`` and execute inside the
analysis VM, not on this host. Until now a change was carried over by hand with
``multipass transfer``, one file at a time, which is how the repository copy and the
VM copy drift apart: a fix tested on the VM never lands in the repository, or a
change committed here never reaches the VM the measurement cycles run against.

This makes that copy one reviewable step, and ``--check`` answers the question the
drift causes -- which files differ, in which direction -- without changing anything.

Safety:

* Copies this repository's runtime source onto the VM. It never copies back, never
  touches ``data/`` on either side, and never runs a package.
* Files that exist only on the VM are reported and left alone, never deleted: this
  script cannot tell a fix that never came back from leftover state.
* ``__pycache__``, ``.venv``, logs, samples and build outputs are skipped. They are
  the VM's own state, not runtime source.

Transport:

* ``--vm NAME`` reaches the local analysis VM through multipass. This is the default.
* ``--ssh [USER@]HOST`` reaches an ordinary VM over ssh/scp, which is what a cloud
  DAST host is: no multipass daemon in front of it. Only the transport changes -- the
  comparison, the exclusions and the newline rewrite are properties of the runtime,
  not of how it travels.

Usage:
  sync_runtime_to_vm.py --check
  sync_runtime_to_vm.py --apply
  sync_runtime_to_vm.py --ssh ubuntu@10.0.0.5 --identity-file ~/.ssh/hyena-dast --check
"""

from __future__ import annotations

import argparse
import hashlib
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

REPOSITORY_ROOT_FOR_IMPORT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT_FOR_IMPORT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT_FOR_IMPORT))

from hyena_dast.vm_layout import (  # noqa: E402
    DEFAULT_VM_HOME,
    VM_HOME_VARIABLE,
    VM_LAYOUT_VARIABLE,
    common_roots,
    npm_root,
    pypi_root,
    scripts_roots,
    vm_home,
    vm_layout,
    vm_setup_root,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = REPOSITORY_ROOT / "modules" / "dast" / "runtime"

DEFAULT_VM = "dast-vm"

# Where each runtime lives on the VM. These are the paths the executors invoke.
# One repository directory can land in more than one place: the VM does not keep
# the two runtimes under a shared parent the way this repository does, so the
# scripts they both call have to exist beside each of them. npm/run.sh resolves
# ../scripts from /home/ubuntu/dast-npm-fresh, and PyPI's sandbox.py resolves
# parents[3]/scripts from /home/ubuntu/dast-pypi-fresh/PyPI -- two different
# directories for the same file.
VM_TARGETS = {
    "PyPI": [f"{pypi_root()}/PyPI"],
    "npm": [npm_root()],
    "scripts": list(scripts_roots()),
}
# The machine-level scripts: the quarantine volume provisioning creates, and the egress
# lockdown. Pushed like the rest, so the VM runs the reviewed copy.
VM_TARGETS["vm"] = [vm_setup_root()]
if (RUNTIME_ROOT / "dast_common").is_dir():
    # Code both runtimes import. One home on the shared layout, a copy in each runtime
    # tree on the flat one -- see hyena_dast.vm_layout.common_roots.
    VM_TARGETS["dast_common"] = list(common_roots())

# The VM's own state, not runtime source. Copying over these would destroy results.
EXCLUDED_DIRECTORIES = frozenset(
    {"__pycache__", ".venv", ".git", "data", "samples", "work", "build", "node_modules"}
)
EXCLUDED_PREFIXES = ("logs",)

# Build outputs and leftovers, not source. The Go extractor is compiled on the VM.
EXCLUDED_SUFFIXES = (".exe", ".pyc", ".bak")

COMMAND_TIMEOUT_SECONDS = 300

NUL = bytes([0])
CRLF = bytes([13, 10])
LF = bytes([10])


# This host checks out text files with CRLF and the VM stores them with LF, so raw
# digests disagree on every shell script while the content is identical. Comparing normalized text
# is what makes "differs" mean the file actually changed. Binary files, which a
# newline rewrite would corrupt, are compared byte for byte.
def _acceptable_digests(data: bytes) -> set[str]:
    """Every digest this file could legitimately have on the other side.

    This host checks out text with CRLF and the VM stores it with LF, so a raw
    comparison called all 32 shell scripts different when not one of them was.
    Hashing both newline forms of the same text makes 'differs' mean the content
    changed, in whichever direction the file was last copied. Binary files, which
    a newline rewrite would corrupt, contribute only their own bytes.
    """

    digests = {hashlib.sha256(data).hexdigest()}
    if NUL not in data:
        as_lf = data.replace(CRLF, LF)
        digests.add(hashlib.sha256(as_lf).hexdigest())
        digests.add(hashlib.sha256(as_lf.replace(LF, CRLF)).hexdigest())
    return digests


class Transport(Protocol):
    """How this script reaches the analysis VM: run a shell command, put a file."""

    @property
    def target(self) -> str:
        """What to call the far side in a message."""
        ...

    def run(self, script: str) -> subprocess.CompletedProcess[str]: ...

    def upload(self, source: Path, remote_path: str) -> None: ...


@dataclass(frozen=True, slots=True)
class MultipassTransport:
    """The local analysis VM, reached through the multipass CLI."""

    vm: str

    @property
    def target(self) -> str:
        return self.vm

    def run(self, script: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["multipass", "exec", self.vm, "--", "bash", "-c", script],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    def upload(self, source: Path, remote_path: str) -> None:
        subprocess.run(
            ["multipass", "transfer", str(source), f"{self.vm}:{remote_path}"],
            check=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )


@dataclass(frozen=True, slots=True)
class SshTransport:
    """A VM reached over SSH, which is every VM that is not on this machine.

    The cloud DAST host is an ordinary VM with no multipass daemon in front of it, so
    the same push has to go over ``ssh`` and ``scp``. Only the transport changes: what
    is compared, what is excluded and the newline rewrite are the same, because they
    are properties of the runtime and not of how it gets there.

    Host key checking is left at the caller's ssh configuration on purpose. Turning it
    off here would mean this script silently accepts a different machine answering for
    the analysis VM, which is the one thing the far side must not be able to do.
    """

    destination: str
    identity_file: Path | None = None
    port: int | None = None

    @property
    def target(self) -> str:
        return self.destination

    def _options(self) -> list[str]:
        """Flags both tools spell the same. The port is not one of them: ssh takes
        ``-p`` and scp takes ``-P``, so each caller adds its own."""

        if self.identity_file is None:
            return []
        return ["-i", str(self.identity_file)]

    def run(self, script: str) -> subprocess.CompletedProcess[str]:
        command = ["ssh", *self._options()]
        if self.port is not None:
            command += ["-p", str(self.port)]
        command += [self.destination, "bash", "-c", shlex.quote(script)]
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )

    def upload(self, source: Path, remote_path: str) -> None:
        command = ["scp", *self._options()]
        if self.port is not None:
            command += ["-P", str(self.port)]
        command += [str(source), f"{self.destination}:{remote_path}"]
        subprocess.run(command, check=True, timeout=COMMAND_TIMEOUT_SECONDS)


@dataclass(frozen=True, slots=True)
class Difference:
    runtime: str
    relative: str
    state: str


def _is_excluded(relative: Path) -> bool:
    return any(
        part in EXCLUDED_DIRECTORIES or part.startswith(EXCLUDED_PREFIXES)
        for part in relative.parts
    )


def _wanted_digest(data: bytes) -> str:
    """The digest the VM copy should have.

    The VM runs Linux, so a text file belongs there with LF endings -- a shell
    script pushed with CRLF is not a cosmetic difference, it is a script bash
    refuses to parse. Binary content is wanted exactly as it is here.
    """

    if NUL in data:
        return hashlib.sha256(data).hexdigest()
    return hashlib.sha256(data.replace(CRLF, LF)).hexdigest()


class LocalRootMissing(RuntimeError):
    """This repository's runtime tree is not where the script expects it.

    The mirror image of ``RemoteRootUnusable``, and the same reading error: an empty
    local listing makes every file on the VM look like it exists only there, and the
    answer becomes "0 file(s) to push, N only on the VM" -- which says the repository
    has no runtime rather than that the script was run from the wrong place.

    A known failure: a copy of the script run from outside the checkout resolves
    ``REPOSITORY_ROOT`` to `/`, so ``RUNTIME_ROOT`` points at the wrong tree. Run it from
    the checkout's own ``scripts`` directory.
    """

    def __init__(self, root: Path) -> None:
        super().__init__(
            f"this repository's runtime tree is not at {root}. The script locates it "
            "relative to its own file, so run the copy that sits in the repository "
            "(or the image's /app/scripts), not one copied elsewhere."
        )
        self.root = root


def _local_files(runtime: str) -> dict[str, tuple[str, set[str]]]:
    root = RUNTIME_ROOT / runtime
    if not root.is_dir():
        raise LocalRootMissing(root)
    digests: dict[str, tuple[str, set[str]]] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if _is_excluded(relative) or relative.name.endswith(EXCLUDED_SUFFIXES):
            continue
        data = path.read_bytes()
        digests[relative.as_posix()] = (_wanted_digest(data), _acceptable_digests(data))
    return digests


class RemoteRootUnusable(RuntimeError):
    """The VM's runtime root could not be listed, so nothing can be said about drift.

    Not a RuntimeError by accident: the caller has to tell this apart from real drift.
    ``cd <root> 2>/dev/null || exit 0`` used to make an absent root, an unreadable one
    and a wrong path all look the same as an empty one -- and an empty remote listing
    reads as "every file is missing on the VM".

    A drift check can answer "N file(s) to push, 0 only on the VM" while the runtime is
    in fact identical, when the ssh session's ``HOME`` differs from the default
    ``vm_home()`` and neither guessed path is readable, so both produce nothing.
    Answering "push everything" to that question is
    worse than answering nothing: the push would have written a full runtime tree into
    whichever directory the wrong root named.
    """

    def __init__(self, remote_root: str, target: str, reason: str) -> None:
        super().__init__(
            f"could not list {remote_root} on {target}: {reason}. "
            f"Check {VM_HOME_VARIABLE} and {VM_LAYOUT_VARIABLE} -- the default home is "
            f"{DEFAULT_VM_HOME!r}, which is not every VM's."
        )
        self.remote_root = remote_root
        self.reason = reason


_ROOT_ABSENT = 3
_ROOT_UNREADABLE = 4


def _remote_files(transport: Transport, remote_root: str) -> dict[str, str]:
    """Digest every file under the VM's runtime root, the same way as locally.

    Raises ``RemoteRootUnusable`` when the root cannot be listed. An empty directory is
    a real answer and returns ``{}``; a directory that is not there, or that this user
    cannot enter, is not.
    """

    prune = " -o ".join(f"-name {shlex.quote(name)}" for name in sorted(EXCLUDED_DIRECTORIES))
    quoted = shlex.quote(remote_root)
    script = (
        f"if [ ! -d {quoted} ]; then exit {_ROOT_ABSENT}; fi; "
        f"if [ ! -r {quoted} ] || [ ! -x {quoted} ]; then exit {_ROOT_UNREADABLE}; fi; "
        f"cd {quoted} || exit {_ROOT_UNREADABLE}; "
        f"find . '(' {prune} -o -name 'logs*' ')' -prune -o -type f -print0 "
        "| xargs -0 sha256sum 2>/dev/null"
    )
    result = transport.run(script)
    if result.returncode == _ROOT_ABSENT:
        # `[ -d ]` is also false when a parent cannot be searched, which happens when a
        # home directory is mode 700. Both readings are reported.
        raise RemoteRootUnusable(
            remote_root, transport.target, "no such directory, or a parent is not searchable"
        )
    if result.returncode == _ROOT_UNREADABLE:
        raise RemoteRootUnusable(remote_root, transport.target, "not readable by this user")
    if result.returncode != 0:
        raise RuntimeError(
            f"could not read {remote_root} on {transport.target}: {result.stderr.strip()}"
        )
    digests: dict[str, str] = {}
    for line in result.stdout.splitlines():
        digest, _, name = line.partition(" ")
        # sha256sum marks a binary read with a leading '*'.
        name = name.strip().lstrip("*")
        if name.startswith("./"):
            name = name[2:]
        if name.endswith(EXCLUDED_SUFFIXES):
            continue
        if name:
            digests[name] = digest
    return digests


def differences(transport: Transport) -> list[Difference]:
    found: list[Difference] = []
    for runtime, remote_roots in VM_TARGETS.items():
        local = _local_files(runtime)
        # Where a directory has more than one home on the VM, the first is the one
        # compared; the others are kept in step by the push below.
        remote = _remote_files(transport, remote_roots[0])
        for relative, (wanted, accepted) in local.items():
            if relative not in remote:
                found.append(Difference(runtime, relative, "missing-on-vm"))
            elif remote[relative] == wanted:
                continue
            elif remote[relative] in accepted:
                # Same text, wrong newlines. Reported separately because the
                # cause and the reading are different: nobody edited this file,
                # an earlier push copied CRLF onto a machine that cannot run it.
                found.append(Difference(runtime, relative, "newlines-on-vm"))
            else:
                found.append(Difference(runtime, relative, "differs"))
        for relative in remote:
            if relative not in local:
                found.append(Difference(runtime, relative, "only-on-vm"))
    return found


def _place_command(staged: str, remote_path: str) -> str:
    """Move the staged copy into place with the permissions the VM's file already had.

    The upload carries the mode of the file it was read from, and most of the runtime's
    shell scripts are recorded in git without an executable bit (they were committed from
    Windows). Provisioning had made them executable on the VM; a push that replaced one
    with a 644 copy would make every later run die on `Permission denied`. So an existing
    file keeps its own mode, and a new file that starts with `#!` is made executable.
    """

    source = shlex.quote(staged)
    target = shlex.quote(remote_path)
    return (
        f"if [ -e {target} ]; then chmod --reference={target} {source}; "
        f'elif [ "$(head -c 2 {source})" = "#!" ]; then chmod a+x {source}; fi; '
        f"mv -f {source} {target}"
    )


def _push(transport: Transport, runtime: str, relative: str) -> None:
    """Copy one file to the VM, with text rewritten to the newlines Linux needs.

        This host checks the runtime out with CRLF. `multipass transfer` copies
        bytes, so pushing such a file verbatim lands `
    ` at the end of every line
        -- and bash then reads `set -o pipefail
    ` as an invalid option and
        `case ... in
    ` as a syntax error, which is to say the push silently
        breaks the runtime it was supposed to update. The digest comparison already
        treats both newline forms as the same content, so without this the drift
        check would go on reporting the file as in sync while the VM could not run
        it. Binary files, which a newline rewrite would corrupt, are copied as-is.

    Each file lands beside its target and is moved into place, because the VM is not
    idle. A run that reads a half-written `run.sh` dies on a shell syntax error.
    A rename within one directory is atomic on Linux, so a reader sees either the old
    file or the new one.
    """

    source = RUNTIME_ROOT / runtime / relative
    data = source.read_bytes()
    for remote_root in VM_TARGETS[runtime]:
        remote_path = f"{remote_root}/{relative}"
        parent = remote_path.rsplit("/", 1)[0]
        made = transport.run(f"mkdir -p {shlex.quote(parent)}")
        if made.returncode != 0:
            raise RuntimeError(
                f"could not create {parent} on {transport.target}: {made.stderr.strip()}"
            )
        staged = f"{remote_path}.hyena-sync"
        if NUL in data or CRLF not in data:
            transport.upload(source, staged)
        else:
            with tempfile.TemporaryDirectory() as scratch:
                normalized = Path(scratch) / source.name
                normalized.write_bytes(data.replace(CRLF, LF))
                transport.upload(normalized, staged)
        moved = transport.run(_place_command(staged, remote_path))
        if moved.returncode != 0:
            transport.run(f"rm -f {shlex.quote(staged)}")
            raise RuntimeError(
                f"could not replace {remote_path} on {transport.target}: {moved.stderr.strip()}"
            )


def build_transport(args: argparse.Namespace) -> Transport:
    """Pick the transport from the arguments, without guessing."""

    if args.ssh:
        return SshTransport(
            destination=args.ssh,
            identity_file=args.identity_file,
            port=args.port,
        )
    return MultipassTransport(vm=args.vm)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    where = parser.add_mutually_exclusive_group()
    where.add_argument(
        "--vm", default=DEFAULT_VM, help=f"multipass VM name (default: {DEFAULT_VM})"
    )
    where.add_argument(
        "--ssh",
        default=None,
        metavar="[USER@]HOST",
        help="reach the VM over ssh/scp instead of multipass",
    )
    parser.add_argument(
        "--identity-file", type=Path, default=None, help="ssh private key (with --ssh)"
    )
    parser.add_argument("--port", type=int, default=None, help="ssh port (with --ssh)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="report drift, change nothing")
    group.add_argument(
        "--apply",
        action="store_true",
        help="copy this repository's runtime source onto the VM",
    )
    args = parser.parse_args(argv)
    if args.ssh is None and (args.identity_file is not None or args.port is not None):
        parser.error("--identity-file and --port apply to --ssh")

    transport = build_transport(args)
    # Which paths were compared, before any answer about them. A false
    # "file(s) to push" can be read as real drift when nothing in the output says which
    # roots were looked at.
    print(f"{transport.target}: layout {vm_layout()}, home {vm_home()}")
    for runtime, roots in sorted(VM_TARGETS.items()):
        print(f"  {runtime:14s} {' '.join(roots)}")
    try:
        found = differences(transport)
    except (RemoteRootUnusable, LocalRootMissing) as error:
        print(f"refusing to answer: {error}", file=sys.stderr)
        return 2
    if not found:
        print(f"{transport.target}: runtime matches this repository")
        return 0

    for entry in sorted(found, key=lambda item: (item.runtime, item.relative)):
        print(f"  {entry.state:14s} {entry.runtime}/{entry.relative}")

    only_on_vm = [entry for entry in found if entry.state == "only-on-vm"]
    pushable = [entry for entry in found if entry.state != "only-on-vm"]

    if args.check:
        print(f"{len(pushable)} file(s) to push, {len(only_on_vm)} only on the VM")
        return 1

    for entry in pushable:
        _push(transport, entry.runtime, entry.relative)
    print(f"pushed {len(pushable)} file(s) to {transport.target}")
    if only_on_vm:
        print(
            f"{len(only_on_vm)} file(s) exist only on the VM and were left alone. "
            "Bring anything worth keeping back into the repository by hand."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
