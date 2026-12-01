"""What leaves the Pod, and what must not.

The Pod's disk is the only copy of a cycle's results -- a hosted Pod may have no persistent
volume -- so the export is what stands between a reclaimed machine and a lost
run. These cover the ways an uploader goes wrong: it uploads something it should not (a
collected package), it records reports as safe that never arrived, or it needs rights the
Pod's create-only key does not have.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tarfile
import urllib.error
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hyena_worker.export import (
    ExportConfig,
    ExportRefused,
    encrypt_command,
    export_once,
    object_name,
    pending_reports,
    sources,
    split_destination,
    upload,
    upload_url,
)


def _config(tmp_path: Path, **overrides: object) -> ExportConfig:
    reports = tmp_path / "data" / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    passphrase = tmp_path / "passphrase"
    passphrase.write_text("correct horse battery staple\n", encoding="utf-8")
    defaults: dict[str, object] = {
        "reports_root": reports,
        "state_path": tmp_path / "export-state.json",
        "destination": "gs://example-bucket/run1",
        "passphrase_file": passphrase,
        "quarantine_root": tmp_path / "data" / "quarantine",
    }
    return ExportConfig(**{**defaults, **overrides})  # type: ignore[arg-type]


def _report(config: ExportConfig, name: str) -> Path:
    path = config.reports_root / name
    path.write_text(json.dumps({"report_id": name.removesuffix(".json")}), encoding="utf-8")
    return path


def _program(command: list[str]) -> str:
    """The program name, however the export resolved it on this host's PATH."""

    return Path(command[0]).name.split(".")[0]


class _Response:
    """The part of an HTTP response the uploader reads."""

    def __init__(self, body: dict[str, Any]) -> None:
        self._body = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _Recorder:
    """Stands in for subprocess.run and urlopen; neither runs in a unit test."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []
        self.uploads: list[Any] = []

    def __call__(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        self.commands.append(list(command))
        # The encrypted file has to exist for the upload step to be given a real path.
        if _program(command) == "openssl":
            Path(command[command.index("-out") + 1]).write_bytes(b"encrypted")
        if _program(command) == "gcloud":
            return subprocess.CompletedProcess(command, 0, stdout=b"ya29.fixture-token\n")
        return subprocess.CompletedProcess(command, 0)

    def opener(self, request: Any, timeout: float) -> Any:
        self.uploads.append(request)
        return _Response({"name": "fixture"})


def test_only_reports_the_index_and_the_preflight_go_into_the_archive(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        run_index=tmp_path / "run-index.jsonl",
        preflight_root=tmp_path / "data" / "preflight",
    )
    (tmp_path / "run-index.jsonl").write_text("{}\n", encoding="utf-8")
    preflight = tmp_path / "data" / "preflight"
    preflight.mkdir(parents=True)
    (preflight / "preflight-npm.json").write_text("{}", encoding="utf-8")
    (preflight / "preconditions.json").write_text("{}", encoding="utf-8")
    report = _report(config, "one.json")

    members = sources(config, [report])

    assert [arcname for _, arcname in members] == [
        "reports/one.json",
        "logs/run-index.jsonl",
        "preflight/preflight-npm.json",
        "preflight/preconditions.json",
    ]


def test_a_file_in_the_quarantine_is_refused_not_skipped(tmp_path: Path) -> None:
    """A silent skip is how a sample reaches object storage unnoticed."""

    config = _config(tmp_path)
    quarantine = tmp_path / "data" / "quarantine"
    quarantine.mkdir(parents=True)
    sample = quarantine / "evil.json"
    sample.write_text("{}", encoding="utf-8")

    with pytest.raises(ExportRefused, match="quarantine store"):
        sources(config, [sample])


def test_a_package_archive_in_the_report_tree_stops_the_export(tmp_path: Path) -> None:
    """The glob would ignore it and nothing would be said.

    ``*.json`` means a ``.tgz`` here is never uploaded, so this was safe -- but silent,
    and a package archive in the report tree means something upstream is writing to the
    wrong directory. The whole pass stops rather than exporting around it.
    """

    config = _config(tmp_path)
    _report(config, "one.json")
    (config.reports_root / "left-pad-1.0.0.tgz").write_bytes(b"not really a package")

    recorder = _Recorder()
    with pytest.raises(ExportRefused, match="package archive"):
        pending_reports(config)
    with pytest.raises(ExportRefused, match="package archive"):
        export_once(config, run=recorder, opener=recorder.opener)


def test_a_compressed_report_is_exported_not_refused(tmp_path: Path) -> None:
    """Retention gzips older reports in place, and ".json.gz" ends in ".gz".

    If compressed reports were refused, every export pass would fail and nothing would
    leave the machine. A report is
    what the tree is for -- only a package archive stops the pass.
    """

    config = _config(tmp_path)
    _report(config, "one.json")
    (config.reports_root / "two.json.gz").write_bytes(b"\x1f\x8b compressed report")

    assert [path.name for path in pending_reports(config)] == ["one.json", "two.json.gz"]


def test_a_package_archive_still_stops_a_tree_that_holds_compressed_reports(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path)
    (config.reports_root / "two.json.gz").write_bytes(b"\x1f\x8b compressed report")
    (config.reports_root / "left-pad-1.0.0.tar.gz").write_bytes(b"not really a package")

    with pytest.raises(ExportRefused, match="package archive"):
        pending_reports(config)


def test_the_destination_must_be_object_storage(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="gs://"):
        _config(tmp_path, destination="/mnt/somewhere")


def test_the_upload_refuses_to_overwrite_and_needs_no_read() -> None:
    """Uploads with the Pod's own create-only key.

    ``gcloud storage cp`` reads the destination object first, which
    ``roles/storage.objectCreator`` may not do, so every upload would fail with 403. The
    JSON API's media upload needs no read, and ``ifGenerationMatch=0`` makes the server
    refuse an overwrite with a 412 on a second upload of the same name.
    """

    url = upload_url("gs://example-bucket/run1/", "x.tar.gz.enc")

    assert url.startswith("https://storage.googleapis.com/upload/storage/v1/b/example-bucket/o?")
    assert "uploadType=media" in url
    assert "ifGenerationMatch=0" in url
    assert "name=run1%2Fx.tar.gz.enc" in url


def test_a_destination_without_a_prefix_writes_to_the_bucket_root() -> None:
    assert split_destination("gs://example-bucket") == ("example-bucket", "")
    assert split_destination("gs://example-bucket/a/b/") == ("example-bucket", "a/b")
    assert "name=x.tar.gz.enc" in upload_url("gs://example-bucket", "x.tar.gz.enc")


def test_the_access_token_never_reaches_a_command_line(tmp_path: Path) -> None:
    """A bearer token in argv is readable by every other process on the machine."""

    payload = tmp_path / "bundle.enc"
    payload.write_bytes(b"encrypted")
    recorder = _Recorder()

    reported = upload(
        payload,
        "gs://example-bucket/run1",
        "x.tar.gz.enc",
        run=recorder,
        opener=recorder.opener,
    )

    assert reported == "fixture"
    assert [_program(command) for command in recorder.commands] == ["gcloud"]
    assert not any("ya29" in part for command in recorder.commands for part in command)
    assert recorder.uploads[0].get_header("Authorization") == "Bearer ya29.fixture-token"
    assert recorder.uploads[0].method == "POST"


def test_an_empty_token_stops_the_upload(tmp_path: Path) -> None:
    """Uploading unauthenticated would 401 per file and read like a network fault."""

    payload = tmp_path / "bundle.enc"
    payload.write_bytes(b"encrypted")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, 0, stdout=b"\n")

    with pytest.raises(RuntimeError, match="access token"):
        upload(payload, "gs://example-bucket", "x.enc", run=run, opener=lambda *a, **k: None)


def test_the_passphrase_is_read_from_a_file_not_an_argument(tmp_path: Path) -> None:
    """A passphrase in argv is readable by every process on the machine."""

    command = encrypt_command(tmp_path / "a.tar.gz", tmp_path / "a.enc", tmp_path / "secret")

    assert f"file:{tmp_path / 'secret'}" in command
    assert not any("correct horse" in part for part in command)


def test_already_exported_reports_are_not_sent_twice(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _report(config, "one.json")
    recorder = _Recorder()

    first = export_once(config, run=recorder, opener=recorder.opener)
    second = export_once(config, run=recorder, opener=recorder.opener)

    assert first.reports == 1
    assert second.reports == 0
    assert len(recorder.uploads) == 1  # the second pass uploaded nothing


def test_a_rewritten_report_is_exported_again(tmp_path: Path) -> None:
    config = _config(tmp_path)
    path = _report(config, "one.json")
    recorder = _Recorder()
    export_once(config, run=recorder, opener=recorder.opener)

    path.write_text(json.dumps({"report_id": "one", "human_review_outcome": "false_positive"}))
    again = export_once(config, run=recorder, opener=recorder.opener)

    assert again.reports == 1


def test_a_failed_upload_leaves_the_state_alone(tmp_path: Path) -> None:
    """Recording a report as exported before it arrived would lose it silently."""

    config = _config(tmp_path)
    _report(config, "one.json")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if _program(command) == "openssl":
            Path(command[command.index("-out") + 1]).write_bytes(b"encrypted")
            return subprocess.CompletedProcess(command, 0)
        return subprocess.CompletedProcess(command, 0, stdout=b"ya29.fixture-token\n")

    def refusing(request: Any, timeout: float) -> Any:
        raise urllib.error.HTTPError(request.full_url, 412, "Precondition Failed", {}, None)  # type: ignore[arg-type]

    with pytest.raises(urllib.error.HTTPError):
        export_once(config, run=run, opener=refusing)

    assert config.state_path.exists() is False
    assert [path.name for path in pending_reports(config)] == ["one.json"]


def test_the_object_name_carries_the_time_it_was_written(tmp_path: Path) -> None:
    config = _config(tmp_path, label="run1-7b")

    name = object_name(config, datetime(2026, 9, 12, 5, 13, 30, tzinfo=UTC))

    assert name == "run1-7b-20260912T051330Z.tar.gz.enc"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is not on this host")
def test_the_archive_really_decrypts_back_to_the_reports(tmp_path: Path) -> None:
    """The encryption step runs for real here, or it is only a command shape in a test.

    An archive nobody has decrypted is an archive whose passphrase handling has never
    been exercised -- and the whole point is to be able to read these back after the Pod
    is gone.
    """

    config = _config(tmp_path)
    _report(config, "one.json")
    kept = tmp_path / "kept.enc"

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if _program(command) == "gcloud":
            return subprocess.CompletedProcess(command, 0, stdout=b"ya29.fixture-token\n")
        return subprocess.run(command, check=True, capture_output=True)

    def opener(request: Any, timeout: float) -> Any:
        # The payload is the open file the uploader streams; keep the bytes before the
        # temporary directory vanishes.
        kept.write_bytes(request.data.read())
        return _Response({"name": "kept"})

    export_once(config, run=run, opener=opener)

    restored = tmp_path / "restored.tar.gz"
    subprocess.run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "600000",
            "-in",
            str(kept),
            "-out",
            str(restored),
            "-pass",
            f"file:{config.passphrase_file}",
        ],
        check=True,
        capture_output=True,
    )
    with tarfile.open(restored) as bundle:
        names = bundle.getnames()
        member = bundle.extractfile("reports/one.json")
        assert member is not None
        assert json.loads(member.read())["report_id"] == "one"
    assert names == ["reports/one.json"]
