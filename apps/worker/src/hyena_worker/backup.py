"""Dump the work queue off the Pod, for the same reason the reports go off it.

The reports are the result; the queue is the position. Without it a reclaimed Pod does
not merely lose the last few minutes -- it loses which artifacts were claimed, which
were done and which were waiting, and the next Pod either re-analyses everything or
skips work nobody did. Postgres lives on the machine's own data disk (an encrypted
disk on a VM; a hosted Pod may have no persistent volume), and it also holds the
review records, so a dump has to leave the machine on a cadence.

The same three rules as the report export, for the same reasons: encrypted before it
leaves (the queue rows name packages under analysis), the passphrase read from a file
rather than argv, and create-only uploads so a compromised Pod cannot erase the history.

A dump is a single object, not an incremental set, so there is no export state to keep:
every pass writes a new timestamped object and the bucket's versioning keeps what came
before.
"""

from __future__ import annotations

import logging
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from hyena_worker.export import encrypt_command, resolve, upload

LOGGER = logging.getLogger("hyena.worker.backup")

# Custom format, not plain SQL: it restores with pg_restore into a differently named
# database and does not depend on the dump and the server agreeing about roles.
DUMP_FORMAT = "custom"


@dataclass(frozen=True, slots=True)
class BackupConfig:
    destination: str
    passphrase_file: Path
    # Either a socket directory and a database name (the Pod's own Postgres, peer
    # authentication, no password anywhere) or a full DSN for an external one.
    database: str = "hyena"
    socket_dir: PurePosixPath | None = None
    user: str = "hyena"
    dsn: str | None = None
    pg_dump: str = "pg_dump"
    label: str = "queue"

    def __post_init__(self) -> None:
        if not self.destination.startswith("gs://"):
            raise ValueError("backup destination must be a gs:// URI")
        if self.dsn is None and self.socket_dir is None:
            raise ValueError("backup needs either a DSN or a socket directory")


@dataclass(frozen=True, slots=True)
class BackupResult:
    object_name: str
    bytes_written: int


def object_name(config: BackupConfig, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"{config.label}-{stamp}.pgc.enc"


def dump_command(config: BackupConfig, destination: Path) -> list[str]:
    """``pg_dump`` over the local socket, or against the DSN when one is given.

    No password ever appears here. The Pod's Postgres has none -- it listens on no TCP
    port and authenticates the OS user over the socket -- and an external one carries
    its credential inside the DSN the deployment already holds.
    """

    command = [config.pg_dump, "--format", DUMP_FORMAT, "--file", str(destination)]
    if config.dsn is not None:
        return [*command, "--dbname", config.dsn]
    return [*command, "--host", str(config.socket_dir), "--username", config.user, config.database]


def backup_once(
    config: BackupConfig,
    *,
    run: object = subprocess.run,
    opener: object = urllib.request.urlopen,
    now: datetime | None = None,
) -> BackupResult:
    """One dump, encrypted and uploaded. Nothing is kept on the Pod afterwards."""

    name = object_name(config, now)
    runner = run
    with tempfile.TemporaryDirectory(prefix="hyena-backup-") as scratch:
        dump = Path(scratch) / "queue.pgc"
        encrypted = Path(scratch) / name
        runner(  # type: ignore[operator]
            resolve(dump_command(config, dump)), check=True, capture_output=True
        )
        if not dump.exists():
            raise RuntimeError("pg_dump reported success but wrote no file")
        size = dump.stat().st_size
        runner(  # type: ignore[operator]
            resolve(encrypt_command(dump, encrypted, config.passphrase_file)),
            check=True,
            capture_output=True,
        )
        upload(encrypted, config.destination, name, run=runner, opener=opener)
    LOGGER.info("uploaded a %d byte queue dump as %s", size, name)
    return BackupResult(object_name=name, bytes_written=size)
