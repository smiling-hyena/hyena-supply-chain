"""Pull finished reports back out of the bucket so a viewer can show them.

``export`` is the only way results leave a Pod, and it encrypts them: the bucket holds
bytes nobody without the passphrase can read. That is the right shape for storage and
the wrong shape for a dashboard, which needs the report JSON on a disk it can read. This
module is the return trip -- download, decrypt, unpack -- and it exists because there is
no other way in: a Pod has no shell, no ssh and no exposed database, so an operator
cannot copy a cycle's reports into it by hand.

It also serves the cases where the viewer's disk is not durable. A hosted Pod
can be reclaimed with its container disk, and a replacement analysis VM or data disk
starts empty; restoring at start-up means the dashboard comes back with its reports
rather than empty.

Three rules, the mirror image of ``export``'s:

* **Only reports come back.** A bundle member that is not ``reports/<name>.json`` is
  refused, and so is anything shaped like a package archive. The archives being unpacked
  were written by our own uploader, but an unpacker that trusts its input is how a
  malicious archive walks out of a bucket and onto a disk -- refused loudly, not skipped.
* **Nothing outside the reports directory is written.** Names are checked before
  extraction: no absolute paths, no ``..``, no links, and a size ceiling per member.
* **Read-only.** Nothing here deletes or overwrites a remote object, and the credential
  it expects grants object read and nothing else. A viewer that can erase the results it
  displays is a viewer that can lose them.

``gcloud storage`` lists and downloads, as in ``export``: the CLI is already in the image
and reading objects is the one thing a create-only key cannot do, so this side needs its
own credential regardless of which client does the work.
"""

from __future__ import annotations

import json
import logging
import subprocess
import tarfile
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from hyena_worker.export import (
    PACKAGE_SUFFIXES,
    PBKDF2_ITERATIONS,
    REPORT_SUFFIXES,
    resolve,
    split_destination,
)

LOGGER = logging.getLogger("hyena.worker.restore")

# What an exported report bundle calls its report members. Everything else in a bundle --
# the run index, the pre-flight reports, the log tails -- is diagnostic material for an
# operator, not something the dashboard reads, so it stays in the bucket.
REPORT_PREFIX = "reports/"

# A report is JSON written by our own reporter. The average is small, but the average is not the
# cap: a package that fires very many syscalls gets a signal list to match and a large
# report. A tight cap refuses such a bundle whole and the dashboard stays empty. 512MiB
# keeps a malformed bundle from filling a Pod's disk from one member while leaving room for the
# tail of real reports.
MAX_MEMBER_BYTES = 512 * 1024 * 1024


class RestoreRefused(RuntimeError):
    """A bundle held something a report tree must not receive."""


@dataclass(frozen=True, slots=True)
class RestoreConfig:
    """Where the bundles are, where the reports go, and what opens them."""

    source: str
    reports_root: Path
    passphrase_file: Path
    # Which objects to consider. Bundles are named ``<label>-<stamp>.tar.gz.enc``, and
    # only the report ones carry reports: a ``logs-`` bundle is the same format with no
    # report members, and a ``queue-`` object is a database dump, not an archive at all.
    label: str = "reports"
    # Names already unpacked. Without it every start-up re-downloads and re-writes every
    # report, which on a large cycle is minutes of work to reach the same disk.
    state_path: Path | None = None

    def __post_init__(self) -> None:
        if not self.source.startswith("gs://"):
            raise ValueError("restore source must be a gs:// prefix")
        split_destination(self.source)

    @property
    def state(self) -> Path:
        return self.state_path or self.reports_root.parent / "restore-state.json"


@dataclass(frozen=True, slots=True)
class RestoreResult:
    objects: tuple[str, ...]
    reports: int


def _load_state(path: Path) -> set[str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    return set(value) if isinstance(value, list) else set()


def _save_state(path: Path, names: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sorted(names)), encoding="utf-8")


def list_command(config: RestoreConfig) -> list[str]:
    return resolve(("gcloud", "storage", "ls", f"{config.source.rstrip('/')}/{config.label}-*"))


def download_command(remote: str, destination: Path) -> list[str]:
    return resolve(("gcloud", "storage", "cp", remote, str(destination)))


def decrypt_command(encrypted: Path, archive: Path, passphrase_file: Path) -> list[str]:
    """The inverse of ``export.encrypt_command``, iteration count spelled out the same."""

    return [
        "openssl",
        "enc",
        "-d",
        "-aes-256-cbc",
        "-pbkdf2",
        "-iter",
        str(PBKDF2_ITERATIONS),
        "-in",
        str(encrypted),
        "-out",
        str(archive),
        "-pass",
        f"file:{passphrase_file}",
    ]


def pending_objects(config: RestoreConfig, *, run: object = subprocess.run) -> list[str]:
    """Bundle names in the bucket that this reports tree has not unpacked yet."""

    listing = run(  # type: ignore[operator]
        list_command(config), check=False, capture_output=True
    )
    if listing.returncode != 0:
        stderr = listing.stderr.decode("utf-8", "replace").strip()
        # "No URLs matched" is an empty bucket prefix, not a failure: a viewer started
        # before the first cycle has nothing to restore and should still come up.
        if "matched no objects" in stderr or "One or more URLs matched no" in stderr:
            return []
        raise RuntimeError(f"could not list {config.source}: {stderr[-500:]}")
    done = _load_state(config.state)
    found = [
        line.strip()
        for line in listing.stdout.decode("utf-8", "replace").splitlines()
        if line.strip().startswith("gs://")
    ]
    return [name for name in sorted(found) if name.rsplit("/", 1)[-1] not in done]


def report_members(archive: Path) -> list[tarfile.TarInfo]:
    """The report members of one bundle, refusing anything a report tree must not hold.

    Checked before a single byte is written. The bundle came from our own uploader, but
    the check costs nothing and the failure it prevents -- a path climbing out of the
    reports directory, a link pointing at a secret file, a package archive landing on a
    viewer's disk -- is not one to discover afterwards.
    """

    members: list[tarfile.TarInfo] = []
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle.getmembers():
            name = member.name
            if not name.startswith(REPORT_PREFIX):
                continue
            relative = name[len(REPORT_PREFIX) :]
            if member.issym() or member.islnk():
                raise RestoreRefused(f"{name} in the bundle is a link. Only reports are accepted")
            if not member.isfile():
                raise RestoreRefused(f"{name} in the bundle is not a regular file")
            if "/" in relative or relative in ("", ".", "..") or Path(relative).is_absolute():
                raise RestoreRefused(f"{name} in the bundle points outside the report directory")
            lowered = relative.casefold()
            report = lowered.endswith(REPORT_SUFFIXES)
            if not report and any(lowered.endswith(suffix) for suffix in PACKAGE_SUFFIXES):
                raise RestoreRefused(
                    f"{name} in the bundle looks like a package archive; samples are not accepted"
                )
            if not report:
                raise RestoreRefused(f"{name} in the bundle is not a report JSON")
            if member.size > MAX_MEMBER_BYTES:
                raise RestoreRefused(
                    f"{name} in the bundle exceeds the limit of {MAX_MEMBER_BYTES} bytes"
                )
            members.append(member)
    return members


def unpack(archive: Path, reports_root: Path) -> int:
    """Write one bundle's report members into ``reports_root``. Returns how many."""

    members = report_members(archive)
    if not members:
        return 0
    reports_root.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as bundle:
        for member in members:
            source = bundle.extractfile(member)
            if source is None:  # pragma: no cover - report_members rejects these already
                raise RestoreRefused(f"Cannot read {member.name} in the bundle")
            # Written by name into the reports directory rather than by the member's own
            # path, so the archive has no say in where anything lands.
            target = reports_root / Path(member.name).name
            with source, target.open("wb") as handle:
                while chunk := source.read(1024 * 1024):
                    handle.write(chunk)
    return len(members)


def restore_once(
    config: RestoreConfig,
    *,
    run: object = subprocess.run,
    objects: Sequence[str] | None = None,
) -> RestoreResult:
    """Download, decrypt and unpack every bundle this tree has not seen yet."""

    remotes = list(objects) if objects is not None else pending_objects(config, run=run)
    if not remotes:
        return RestoreResult(objects=(), reports=0)
    done = _load_state(config.state)
    restored = 0
    taken: list[str] = []
    with tempfile.TemporaryDirectory(prefix="hyena-restore-") as scratch:
        for remote in remotes:
            name = remote.rsplit("/", 1)[-1]
            encrypted = Path(scratch) / name
            archive = Path(scratch) / f"{name}.tar.gz"
            run(download_command(remote, encrypted), check=True, capture_output=True)  # type: ignore[operator]
            run(  # type: ignore[operator]
                decrypt_command(encrypted, archive, config.passphrase_file),
                check=True,
                capture_output=True,
            )
            restored += unpack(archive, config.reports_root)
            encrypted.unlink(missing_ok=True)
            archive.unlink(missing_ok=True)
            taken.append(name)
            done.add(name)
    _save_state(config.state, done)
    LOGGER.info("restored %d report(s) from %d bundle(s)", restored, len(taken))
    return RestoreResult(objects=tuple(taken), reports=restored)
