"""Push finished results off the Pod, because the Pod is not durable storage.

The analysis plane runs on a machine that can be taken away: a preemptible VM, whose
data disk survives preemption but not a deleted instance or a lost disk; a hosted Pod
may have no persistent volume at all, so everything it wrote disappears with it.
Weights can be downloaded again; a long cycle's results and the reports cannot be
produced again. So each finished report is archived and
uploaded as it appears, and losing the machine costs the last few minutes instead of the run.

Three rules this module exists to keep:

* **Samples never leave.** The only sources are the report tree, the run index and the
  pre-flight reports. Anything under the quarantine, and anything shaped like a package
  archive, is refused rather than skipped -- a silent skip in an uploader is how a
  malicious ``.tgz`` ends up in object storage.
* **Encrypted before it leaves.** Reports quote attack code, and Google's own abuse
  detection reads what it stores; the deployment plan's rule against putting samples in
  Cloud Storage exists for that reason. The archive is AES-256 with a passphrase that
  stays in the Pod's secret file, so the bucket holds bytes neither a scanner nor an
  operator without the key can read.
* **Append-only.** Nothing here deletes or overwrites a remote object. The bucket's IAM
  is expected to grant object creation and nothing else, so a compromised Pod cannot
  erase the results of earlier runs.

``gcloud storage`` does the upload rather than a client library: the image already
carries the CLI for the IAP route, and one fewer dependency in the analysis plane is one
fewer thing to audit.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import shutil
import subprocess
import tarfile
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

LOGGER = logging.getLogger("hyena.worker.export")

# Suffixes a collected package arrives as. Present so that a future caller pointing this
# at the wrong directory fails loudly instead of uploading a sample.
PACKAGE_SUFFIXES = (".tgz", ".tar.gz", ".whl", ".zip", ".egg", ".gz", ".bz2", ".xz")

# What a report is called. Retention compresses older reports in place, so the tree
# holds both -- and ".json.gz" ends in ".gz", which is also how a package looks. A
# collected package is never named "<something>.json.gz", so the longer name wins.
REPORT_SUFFIXES = (".json", ".json.gz")

# openssl's own KDF, iteration count spelled out rather than left to the default (which
# has changed between versions and would make an archive undecryptable by a different
# openssl than the one that wrote it).
PBKDF2_ITERATIONS = 600_000

# How much of each daemon log travels. The end is where the failure is, and a tail keeps
# each bundle small enough that carrying logs costs nothing worth counting: a whole
# analyze.log from a large cycle is big.
LOG_TAIL_BYTES = 64 * 1024


def resolve(command: Sequence[str]) -> list[str]:
    """Find the program on PATH, keeping the rest of the command as written.

    The Pod is Linux, where ``openssl`` and ``gcloud`` are plain executables. On a
    Windows operator host ``gcloud`` is a ``.cmd`` shim, which subprocess will not find
    by bare name -- the export then dies with WinError 2 instead of uploading. Resolving
    here keeps the command builders returning the shape the tests assert while letting
    the same code run from either machine.
    """

    program, *rest = command
    return [shutil.which(program) or program, *rest]


class ExportRefused(RuntimeError):
    """A source was not something this is allowed to upload."""


@dataclass(frozen=True, slots=True)
class ExportConfig:
    reports_root: Path
    state_path: Path
    destination: str
    passphrase_file: Path
    # Written by the cycle runner and the queue respectively; both are small and both
    # are what makes a resumed run pick up where it stopped.
    run_index: Path | None = None
    preflight_root: Path | None = None
    quarantine_root: Path | None = None
    # The daemons' own logs. A hosted Pod may have no shell and its host API may serve no logs, so
    # without these a deployment that goes quiet cannot be read at all: the answer can be
    # sitting in a log nobody can reach.
    log_root: Path | None = None
    label: str = "reports"

    def __post_init__(self) -> None:
        if not self.destination.startswith("gs://"):
            raise ValueError("export destination must be a gs:// URI")


@dataclass(frozen=True, slots=True)
class ExportResult:
    uploaded: tuple[str, ...]
    object_name: str | None
    reports: int


def _fingerprint(path: Path) -> list[int]:
    stat = path.stat()
    return [stat.st_size, stat.st_mtime_ns]


def _load_state(path: Path) -> dict[str, list[int]]:
    if not path.exists():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # A truncated state file must not stop the export: re-uploading a report is
        # harmless, losing one is not.
        LOGGER.warning("export state at %s is unreadable; treating every report as new", path)
        return {}
    if not isinstance(loaded, dict):
        return {}
    return {str(name): list(value) for name, value in loaded.items() if isinstance(value, list)}


def pending_reports(config: ExportConfig) -> list[Path]:
    """Reports written since the last successful upload, oldest first.

    Size and modification time, not content hashes: the report tree is append-only in
    practice and hashing every file on every pass would read the whole tree each time.
    """

    state = _load_state(config.state_path)
    if not config.reports_root.is_dir():
        return []
    # The tree is checked, not just the files that match the glob. A package archive
    # sitting here means something upstream is writing to the wrong directory, and the
    # glob alone would ignore it -- safe, but silent, and the next thing pointed at this
    # directory may not glob.
    _refuse_samples(
        [path for path in config.reports_root.iterdir() if path.is_file()],
        config,
        checking="report directory",
    )
    pending = []
    found = {path for suffix in REPORT_SUFFIXES for path in config.reports_root.glob(f"*{suffix}")}
    for path in sorted(found):
        if state.get(path.name) != _fingerprint(path):
            pending.append(path)
    return pending


def _refuse_samples(
    paths: Iterable[Path], config: ExportConfig, *, checking: str = "export list"
) -> None:
    """Stop before the archive is built if anything here is a collected package."""

    quarantine = config.quarantine_root.resolve() if config.quarantine_root else None
    for path in paths:
        resolved = path.resolve()
        if quarantine is not None and quarantine in resolved.parents:
            raise ExportRefused(
                f"{path.name} in {checking} is inside the quarantine store. Samples are not "
                f"exported"
            )
        name = path.name.casefold()
        if name.endswith(".json.gz"):
            continue
        if any(name.endswith(suffix) for suffix in PACKAGE_SUFFIXES):
            raise ExportRefused(
                f"{path.name} in {checking} looks like a package archive. Samples are not exported"
            )


def log_tails(config: ExportConfig, scratch: Path) -> list[tuple[Path, str]]:
    """The end of each daemon log, copied into the bundle as ``logs/<name>.tail``.

    Copied rather than added whole: the file keeps growing while the archive is being
    written, and the name says it is a tail so nobody reads it as the complete log.
    """

    if config.log_root is None or not config.log_root.is_dir():
        return []
    members: list[tuple[Path, str]] = []
    for path in sorted(config.log_root.glob("*.log")):
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                if size > LOG_TAIL_BYTES:
                    handle.seek(size - LOG_TAIL_BYTES)
                payload = handle.read()
        except OSError:
            continue
        copy = scratch / f"{path.name}.tail"
        copy.write_bytes(payload)
        members.append((copy, f"logs/{path.name}.tail"))
    return members


def sources(config: ExportConfig, reports: Sequence[Path]) -> list[tuple[Path, str]]:
    """Every file the archive carries, paired with its name inside the archive."""

    members: list[tuple[Path, str]] = [(path, f"reports/{path.name}") for path in reports]
    if config.run_index is not None and config.run_index.exists():
        members.append((config.run_index, f"logs/{config.run_index.name}"))
    if config.preflight_root is not None and config.preflight_root.is_dir():
        members += [
            (path, f"preflight/{path.name}")
            for path in sorted(config.preflight_root.glob("preflight-*.json"))
        ]
        evidence = config.preflight_root / "preconditions.json"
        if evidence.exists():
            members.append((evidence, "preflight/preconditions.json"))
    _refuse_samples([path for path, _ in members], config)
    return members


def object_name(config: ExportConfig, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"{config.label}-{stamp}.tar.gz.enc"


def encrypt_command(archive: Path, encrypted: Path, passphrase_file: Path) -> list[str]:
    """AES-256-CBC with PBKDF2. The passphrase is read from a file, never an argument."""

    return [
        "openssl",
        "enc",
        "-aes-256-cbc",
        "-salt",
        "-pbkdf2",
        "-iter",
        str(PBKDF2_ITERATIONS),
        "-in",
        str(archive),
        "-out",
        str(encrypted),
        "-pass",
        f"file:{passphrase_file}",
    ]


# The token comes from gcloud, which the Pod entry point has already pointed at the
# service account key. On stdout, so it never appears in a process list the way a header
# on a command line would.
ACCESS_TOKEN_COMMAND = ("gcloud", "auth", "print-access-token")
UPLOAD_ENDPOINT = "https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o"


def split_destination(destination: str) -> tuple[str, str]:
    """``gs://bucket/prefix`` -> ``("bucket", "prefix")``, with the prefix possibly empty."""

    remainder = destination.removeprefix("gs://").strip("/")
    bucket, _, prefix = remainder.partition("/")
    if not bucket:
        raise ValueError("export destination names no bucket")
    return bucket, prefix


def upload_url(destination: str, name: str) -> str:
    """A create that refuses to overwrite, expressed as a URL.

    ``gcloud storage cp`` cannot be used here, and finding that out is what this
    function is: the Pod's key holds ``roles/storage.objectCreator`` and nothing else,
    and ``cp`` reads the destination object first (``storage.objects.get``) to decide how
    to upload. With a create-only key every such upload fails with 403.

    The JSON API's media upload needs no such read. ``ifGenerationMatch=0`` makes the
    server refuse if the object already exists, so append-only is enforced on this side
    too and not only by the bucket's IAM.
    """

    bucket, prefix = split_destination(destination)
    object_name = f"{prefix}/{name}" if prefix else name
    query = urllib.parse.urlencode(
        {"uploadType": "media", "ifGenerationMatch": 0, "name": object_name}
    )
    return f"{UPLOAD_ENDPOINT.format(bucket=bucket)}?{query}"


def upload(
    encrypted: Path,
    destination: str,
    name: str,
    *,
    run: object = subprocess.run,
    opener: object = urllib.request.urlopen,
    timeout_seconds: float = 600.0,
) -> str:
    """Put one file in the bucket and return the object name the server reported."""

    token = run(  # type: ignore[operator]
        resolve(ACCESS_TOKEN_COMMAND), check=True, capture_output=True
    )
    access_token = token.stdout.decode("utf-8").strip()
    if not access_token:
        raise RuntimeError("gcloud returned no access token; is the Pod's key activated?")
    size = encrypted.stat().st_size
    with encrypted.open("rb") as payload:
        request = urllib.request.Request(
            upload_url(destination, name),
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/octet-stream",
                "Content-Length": str(size),
            },
        )
        with opener(request, timeout=timeout_seconds) as response:  # type: ignore[operator]
            body = json.load(response)
    reported = body.get("name") if isinstance(body, dict) else None
    return str(reported or name)


def write_archive(members: Sequence[tuple[Path, str]], archive: Path) -> None:
    with tarfile.open(archive, "w:gz") as bundle:
        for path, arcname in members:
            bundle.add(path, arcname=arcname, recursive=False)


def export_once(
    config: ExportConfig,
    *,
    run: object = subprocess.run,
    opener: object = urllib.request.urlopen,
    now: datetime | None = None,
) -> ExportResult:
    """One archive, one upload, one state update -- in that order.

    The state file is written only after the upload returns, so a Pod that dies
    mid-upload re-exports those reports rather than recording them as safe.
    """

    reports = pending_reports(config)
    runner = run  # named so the injected double reads as the subprocess it replaces

    with tempfile.TemporaryDirectory(prefix="hyena-export-") as scratch:
        tails = log_tails(config, Path(scratch))
        # A pass with no new report still goes out when there are logs. That silence is
        # exactly the case worth reading: an analysis worker that claims nothing writes
        # no report, and before this the bucket stayed empty and said nothing about why.
        if not reports and not tails:
            return ExportResult(uploaded=(), object_name=None, reports=0)
        members = sources(config, reports) + tails
        # Named for what it carries, so a run of `logs-*` objects says at a glance that
        # nothing was being analysed.
        name = object_name(
            dataclasses.replace(config, label=config.label if reports else "logs"), now
        )
        archive = Path(scratch) / "bundle.tar.gz"
        encrypted = Path(scratch) / name
        write_archive(members, archive)
        runner(  # type: ignore[operator]
            resolve(encrypt_command(archive, encrypted, config.passphrase_file)),
            check=True,
            capture_output=True,
        )
        upload(encrypted, config.destination, name, run=runner, opener=opener)

    if reports:
        state = _load_state(config.state_path)
        for path in reports:
            state[path.name] = _fingerprint(path)
        config.state_path.parent.mkdir(parents=True, exist_ok=True)
        config.state_path.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
    LOGGER.info("uploaded %d report(s) and %d log tail(s) as %s", len(reports), len(tails), name)
    return ExportResult(
        uploaded=tuple(arcname for _, arcname in members), object_name=name, reports=len(reports)
    )
