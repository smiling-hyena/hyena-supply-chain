"""The queue dump: what it dumps, and what must never appear on a command line.

The reports say what was decided; the queue says where the run is. A Pod that comes back
without it either re-analyses everything or skips work nobody did, so the dump leaves the
machine on a cadence like the reports do.
"""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
from hyena_worker.backup import BackupConfig, backup_once, dump_command, object_name


def _config(tmp_path: Path, **overrides: object) -> BackupConfig:
    passphrase = tmp_path / "passphrase"
    passphrase.write_text("correct horse battery staple\n", encoding="utf-8")
    defaults: dict[str, object] = {
        "destination": "gs://example-bucket/run1",
        "passphrase_file": passphrase,
        "socket_dir": PurePosixPath("/run/postgresql"),
    }
    return BackupConfig(**{**defaults, **overrides})  # type: ignore[arg-type]


def _program(command: list[str]) -> str:
    """The program name, however the export resolved it on this host's PATH."""

    return Path(command[0]).name.split(".")[0]


class _Recorder:
    def __init__(self) -> None:
        self.commands: list[list[str]] = []
        self.uploads: list[Any] = []

    def __call__(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        self.commands.append(list(command))
        if _program(command) == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"PGDMP fixture")
        if _program(command) == "openssl":
            Path(command[command.index("-out") + 1]).write_bytes(b"encrypted")
        if _program(command) == "gcloud":
            return subprocess.CompletedProcess(command, 0, stdout=b"ya29.fixture-token\n")
        return subprocess.CompletedProcess(command, 0)

    def opener(self, request: Any, timeout: float) -> Any:
        self.uploads.append(request)
        return _Payload()


class _Payload:
    """The uploader only reads a name out of the response."""

    def read(self) -> bytes:
        return b'{"name": "queue-fixture"}'

    def __enter__(self) -> _Payload:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def test_the_pod_database_is_dumped_over_its_socket_with_no_password(tmp_path: Path) -> None:
    """The Pod's Postgres has no password: it listens on no port and trusts the OS user."""

    command = dump_command(_config(tmp_path), tmp_path / "queue.pgc")

    assert command[0] == "pg_dump"
    assert command[command.index("--host") + 1] == "/run/postgresql"
    assert command[command.index("--format") + 1] == "custom"
    assert command[-1] == "hyena"
    assert not any("password" in part.casefold() for part in command)


def test_an_external_database_is_dumped_through_its_dsn(tmp_path: Path) -> None:
    config = _config(tmp_path, socket_dir=None, dsn="postgresql://someone@db.invalid/hyena")

    command = dump_command(config, tmp_path / "queue.pgc")

    assert command[command.index("--dbname") + 1] == "postgresql://someone@db.invalid/hyena"
    assert "--host" not in command


def test_a_backup_needs_somewhere_to_read_from(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="DSN or a socket"):
        _config(tmp_path, socket_dir=None)


def test_the_destination_must_be_object_storage(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="gs://"):
        _config(tmp_path, destination="/mnt/backups")


def test_the_dump_is_encrypted_before_it_is_uploaded(tmp_path: Path) -> None:
    """Queue rows name the packages under analysis, so the bucket must not hold them."""

    recorder = _Recorder()

    result = backup_once(_config(tmp_path), run=recorder, opener=recorder.opener)

    programs = [_program(command) for command in recorder.commands]
    # gcloud is the token, not the upload: the Pod's key may create objects and nothing
    # else, and `gcloud storage cp` reads the destination first.
    assert programs == ["pg_dump", "openssl", "gcloud"]
    assert result.bytes_written == len(b"PGDMP fixture")
    assert result.object_name.endswith(".pgc.enc")
    assert "ifGenerationMatch=0" in recorder.uploads[0].full_url
    assert recorder.uploads[0].method == "POST"
    # The passphrase reaches openssl as a file reference, never as an argument.
    assert not any("correct horse" in part for part in recorder.commands[1])


def test_a_dump_that_wrote_nothing_is_not_uploaded(tmp_path: Path) -> None:
    """pg_dump exiting 0 without a file would otherwise upload an empty backup."""

    def silent(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, 0)

    with pytest.raises(RuntimeError, match="wrote no file"):
        backup_once(_config(tmp_path), run=silent, opener=lambda *a, **k: None)


def test_the_object_name_carries_the_time_it_was_written(tmp_path: Path) -> None:
    name = object_name(_config(tmp_path), datetime(2026, 9, 12, 6, 30, 0, tzinfo=UTC))

    assert name == "queue-20260912T063000Z.pgc.enc"
