from __future__ import annotations

from pathlib import Path

import pytest

from scripts.quarantine_migration import (
    MigrationLimits,
    MigrationSafetyError,
    _physical_disk,
    main,
    plan_migration,
    validate_attestation,
)


def complete_attestation() -> dict[str, object]:
    return {
        "approved_at": "2026-08-25T00:00:00Z",
        "approved_by": "synthetic-test",
        "destination_encrypted": True,
        "destination_filesystem": "ext4",
        "destination_private_disk": True,
        "environment": "offline-dedicated-linux",
        "host_shares_absent": True,
        "network_disconnected": True,
        "retention_decision": "retain-source-until-verified",
        "source_mount_read_only": True,
        "windows_host_offline": True,
    }


def test_synthetic_dry_run_reads_metadata_only(tmp_path: Path) -> None:
    source = tmp_path / "synthetic-source"
    destination = tmp_path / "synthetic-destination"
    source.mkdir()
    destination.mkdir()
    (source / "fixture.txt").write_text("synthetic fixture", encoding="utf-8")

    plan = plan_migration(source, destination, MigrationLimits())

    assert plan.file_count == 1
    assert plan.total_bytes == len("synthetic fixture")
    assert plan.destination_empty is True
    assert plan.content_read is False


def test_dry_run_rejects_symlink(tmp_path: Path) -> None:
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.mkdir()
    destination.mkdir()
    target = source / "target.txt"
    target.write_text("synthetic", encoding="utf-8")
    try:
        (source / "link.txt").symlink_to(target)
    except OSError:
        pytest.skip("symlink creation is not available")

    with pytest.raises(MigrationSafetyError, match="symlinked file"):
        plan_migration(source, destination, MigrationLimits())


def test_dry_run_rejects_limits_and_nonempty_destination(tmp_path: Path) -> None:
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.mkdir()
    destination.mkdir()
    (source / "one.txt").write_text("1234", encoding="utf-8")

    with pytest.raises(MigrationSafetyError, match="per-file limit"):
        plan_migration(source, destination, MigrationLimits(max_file_bytes=3))

    (destination / "occupied.txt").write_text("occupied", encoding="utf-8")
    with pytest.raises(MigrationSafetyError, match="destination must be empty"):
        plan_migration(source, destination, MigrationLimits())


def test_attestation_is_fail_closed() -> None:
    attestation = complete_attestation()
    validate_attestation(attestation)

    attestation["network_disconnected"] = False
    with pytest.raises(MigrationSafetyError, match="network_disconnected"):
        validate_attestation(attestation)

    attestation = complete_attestation()
    attestation["destination_encrypted"] = False
    with pytest.raises(MigrationSafetyError, match="destination_encrypted"):
        validate_attestation(attestation)

    attestation = complete_attestation()
    attestation["template"] = True
    with pytest.raises(MigrationSafetyError, match="example attestation"):
        validate_attestation(attestation)


def test_execute_rejects_windows_before_reading_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("scripts.quarantine_migration.platform.system", lambda: "Windows")

    with pytest.raises(MigrationSafetyError, match="requires Linux"):
        main(
            [
                "--source",
                "Z:/source-does-not-exist",
                "--destination",
                "Z:/destination-does-not-exist",
                "--execute",
            ]
        )


def test_physical_disk_resolution_is_fail_closed() -> None:
    assert _physical_disk([("/dev/mapper/private", "crypt"), ("/dev/sdb", "disk")]) == "/dev/sdb"

    with pytest.raises(MigrationSafetyError, match="exactly one physical disk"):
        _physical_disk([("/dev/sda", "disk"), ("/dev/sdb", "disk")])
