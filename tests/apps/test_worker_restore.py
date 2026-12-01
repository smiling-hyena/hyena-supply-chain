from __future__ import annotations

import json
import subprocess
import tarfile
from pathlib import Path

import pytest
from hyena_worker.restore import (
    RestoreConfig,
    RestoreRefused,
    pending_objects,
    report_members,
    restore_once,
    unpack,
)


def _config(tmp_path: Path, **overrides: object) -> RestoreConfig:
    defaults: dict[str, object] = {
        "source": "gs://example-bucket/run1",
        "reports_root": tmp_path / "data" / "reports",
        "passphrase_file": tmp_path / "passphrase",
        "state_path": tmp_path / "restore-state.json",
    }
    defaults.update(overrides)
    return RestoreConfig(**defaults)  # type: ignore[arg-type]


def _bundle(path: Path, members: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.parent / "staging"
    staging.mkdir(exist_ok=True)
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in members.items():
            source = staging / Path(name).name
            source.write_bytes(payload)
            archive.add(source, arcname=name, recursive=False)
    return path


def test_restore_source_must_be_a_bucket_prefix(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _config(tmp_path, source="/mnt/reports")


def test_unpack_writes_only_report_json(tmp_path: Path) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        {
            "reports/one.json": b'{"report_id": "one"}',
            "reports/two.json": b'{"report_id": "two"}',
            # Everything a bundle carries besides reports stays in the bucket: an
            # operator reads those from the archive, the dashboard never does.
            "logs/analyze.log.tail": b"log line\n",
            "preflight/preflight-npm.json": b"{}",
        },
    )
    reports = tmp_path / "data" / "reports"

    assert unpack(archive, reports) == 2
    assert sorted(path.name for path in reports.glob("*")) == ["one.json", "two.json"]
    assert json.loads((reports / "one.json").read_text(encoding="utf-8"))["report_id"] == "one"


def test_unpack_accepts_a_compressed_report(tmp_path: Path) -> None:
    """Retention gzips reports in place, so a bundle carries both shapes."""

    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        {
            "reports/one.json": b'{"report_id": "one"}',
            "reports/two.json.gz": b"\x1f\x8b compressed report",
        },
    )
    reports = tmp_path / "data" / "reports"

    assert unpack(archive, reports) == 2
    assert sorted(path.name for path in reports.glob("*")) == ["one.json", "two.json.gz"]


def test_unpack_refuses_a_package_archive(tmp_path: Path) -> None:
    """A sample in a report bundle means the uploader is pointed at the wrong tree.

    Refused rather than skipped: a silent skip is how a malicious ``.tgz`` walks out of
    a bucket onto a viewer's disk.
    """

    archive = _bundle(tmp_path / "bundle.tar.gz", {"reports/evil.tgz": b"not a report"})

    with pytest.raises(RestoreRefused, match="samples are not accepted"):
        unpack(archive, tmp_path / "data" / "reports")


def test_unpack_refuses_a_member_outside_the_reports_directory(tmp_path: Path) -> None:
    archive = tmp_path / "bundle.tar.gz"
    payload = tmp_path / "payload.json"
    payload.write_text("{}", encoding="utf-8")
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(payload, arcname="reports/../../escaped.json", recursive=False)

    with pytest.raises(RestoreRefused, match="outside the report directory"):
        unpack(archive, tmp_path / "data" / "reports")


def test_unpack_refuses_a_link(tmp_path: Path) -> None:
    archive = tmp_path / "bundle.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        link = tarfile.TarInfo("reports/secret.json")
        link.type = tarfile.SYMTYPE
        link.linkname = "/run/hyena/export-passphrase"
        bundle.addfile(link)

    with pytest.raises(RestoreRefused, match="link"):
        unpack(archive, tmp_path / "data" / "reports")


def test_a_report_larger_than_the_average_still_restores(tmp_path: Path) -> None:
    """One very large report. Refusing it took the whole bundle with it.

    A package that fires tens of thousands of syscalls gets a signal list to match, so
    the cap has to sit above the tail of real reports, not above their average.
    """

    from hyena_worker.restore import MAX_MEMBER_BYTES

    assert MAX_MEMBER_BYTES > 100 * 1024 * 1024
    archive = _bundle(tmp_path / "bundle.tar.gz", {"reports/big.json": b"{}" * 4096})

    assert unpack(archive, tmp_path / "data" / "reports") == 1


def test_report_members_refuses_an_oversized_member(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("hyena_worker.restore.MAX_MEMBER_BYTES", 4)
    archive = _bundle(tmp_path / "bundle.tar.gz", {"reports/big.json": b"0123456789"})

    with pytest.raises(RestoreRefused, match="exceeds the limit"):
        report_members(archive)


def test_pending_objects_skips_what_was_already_unpacked(tmp_path: Path) -> None:
    config = _config(tmp_path)
    config.state.write_text(json.dumps(["reports-20260912T100000Z.tar.gz.enc"]), encoding="utf-8")
    listing = (
        "gs://example-bucket/run1/reports-20260912T100000Z.tar.gz.enc\n"
        "gs://example-bucket/run1/reports-20260912T110000Z.tar.gz.enc\n"
    )

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args, 0, listing.encode(), b"")

    assert pending_objects(config, run=fake_run) == [
        "gs://example-bucket/run1/reports-20260912T110000Z.tar.gz.enc"
    ]


def test_pending_objects_treats_an_empty_prefix_as_nothing_to_do(tmp_path: Path) -> None:
    """A viewer started before the first cycle has to come up, not refuse to start."""

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args, 1, b"", b"One or more URLs matched no objects.")

    assert pending_objects(_config(tmp_path), run=fake_run) == []


def test_pending_objects_raises_on_a_real_listing_failure(tmp_path: Path) -> None:
    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args, 1, b"", b"403 does not have storage.objects.list")

    with pytest.raises(RuntimeError, match="could not list"):
        pending_objects(_config(tmp_path), run=fake_run)


def test_restore_once_downloads_decrypts_unpacks_and_remembers(tmp_path: Path) -> None:
    config = _config(tmp_path)
    remote = "gs://example-bucket/run1/reports-20260912T120000Z.tar.gz.enc"
    plain = _bundle(tmp_path / "plain.tar.gz", {"reports/one.json": b'{"report_id": "one"}'})
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        if "cp" in args:
            Path(args[-1]).write_bytes(b"ciphertext")
        if "enc" in args:
            # openssl writes the decrypted archive; stand in with the plaintext bundle.
            Path(args[args.index("-out") + 1]).write_bytes(plain.read_bytes())
        return subprocess.CompletedProcess(args, 0, b"", b"")

    result = restore_once(config, run=fake_run, objects=[remote])

    assert result.reports == 1
    assert result.objects == ("reports-20260912T120000Z.tar.gz.enc",)
    assert (config.reports_root / "one.json").exists()
    assert json.loads(config.state.read_text(encoding="utf-8")) == [
        "reports-20260912T120000Z.tar.gz.enc"
    ]
    # Decryption spells out the iteration count, or an archive written by one openssl
    # cannot be opened by another.
    decrypt = next(args for args in calls if "enc" in args)
    assert "-pbkdf2" in decrypt and "600000" in decrypt
    assert f"file:{config.passphrase_file}" in decrypt


def test_restore_once_does_nothing_when_the_bucket_has_nothing_new(tmp_path: Path) -> None:
    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError("nothing should be downloaded")

    result = restore_once(_config(tmp_path), run=fake_run, objects=[])

    assert result == restore_once(_config(tmp_path), run=fake_run, objects=[])
    assert result.reports == 0
