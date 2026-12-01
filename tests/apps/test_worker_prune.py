"""What a 24-hour deployment may delete, and what it must keep.

The rules that matter: a report is never deleted and is compressed only after the
bucket and the notifier have it; evidence and archives are kept by verdict; the disk
guard pauses analysis and lifts only its own pause; nothing outside this deployment's
own names is touched.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from hyena_worker.prune import DAY, PAUSE_MARKER, DiskUsage, PruneConfig, prune_once

NOW = 1_790_000_000.0
WEBHOOK = "https://discord.com/api/webhooks/1/fixture-token-not-real"


class Channel:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def __call__(self, url: str, content: str) -> None:
        assert url == WEBHOOK
        self.messages.append(content)


def _config(tmp_path: Path, **overrides: Any) -> PruneConfig:
    data = tmp_path / "workspace" / "data"
    for name in ("reports", "prepared", "extracted", "dast-work", "quarantine/quarantine"):
        (data / name).mkdir(parents=True, exist_ok=True)
    webhook = tmp_path / "discord-webhook"
    webhook.write_text(WEBHOOK, encoding="utf-8")
    defaults: dict[str, Any] = {
        "workspace": tmp_path / "workspace",
        "reports_root": data / "reports",
        "prepared_root": data / "prepared",
        "extracted_root": data / "extracted",
        "dast_work_root": data / "dast-work",
        "quarantine_root": data / "quarantine" / "quarantine",
        "state_path": tmp_path / "workspace" / "prune-state.json",
        "pause_file": tmp_path / "workspace" / "paused",
        "export_state": tmp_path / "workspace" / "export-state.json",
        "notify_state": tmp_path / "workspace" / "notify-state.json",
        "webhook_file": webhook,
    }
    return PruneConfig(**{**defaults, **overrides})


def _disk(fraction: float) -> Any:
    total = 30 * 1024**3
    return lambda _path: DiskUsage(total, int(total * fraction), total - int(total * fraction))


def _touch(path: Path, age: float) -> Path:
    os.utime(path, (NOW - age, NOW - age))
    return path


def _report(
    config: PruneConfig,
    label: str,
    *,
    age: float,
    sha: str | None = None,
    adopted_root: Path | None = None,
) -> tuple[Path, str, str]:
    artifact_id = str(uuid.uuid4())
    digest = sha or uuid.uuid4().hex * 2
    report_id = str(uuid.uuid4())
    created = NOW - age
    metadata = {"adopted_extraction": {"root": str(adopted_root)}} if adopted_root else {}
    path = config.reports_root / f"{report_id}.json"
    path.write_text(
        json.dumps(
            {
                "report_id": report_id,
                "created_at": _iso(created),
                "artifact": {"artifact_id": artifact_id, "sha256": digest, "metadata": metadata},
                "final_verdict": {"label": label},
            }
        ),
        encoding="utf-8",
    )
    _touch(path, age)
    return path, artifact_id, digest


def _iso(epoch: float) -> str:
    from datetime import UTC, datetime

    return datetime.fromtimestamp(epoch, UTC).isoformat()


def _work(config: PruneConfig, artifact_id: str, age: float = 60) -> Path:
    directory = config.dast_work_root / artifact_id
    (directory / "logs" / "20260101-000001-2").mkdir(parents=True)
    (directory / "logs" / "20260101-000001-2" / "network.pcap").write_bytes(b"x" * 1024)
    return _touch(directory, age)


def _run(config: PruneConfig, *, fraction: float = 0.3, channel: Channel | None = None, **kw: Any):
    return prune_once(
        config, now=lambda: NOW, disk_usage=_disk(fraction), poster=channel or Channel(), **kw
    )


def test_sandbox_evidence_is_kept_only_for_flagged_packages(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _, benign_id, _ = _report(config, "benign", age=60)
    _, unsure_id, _ = _report(config, "insufficient_evidence", age=60)
    _, fresh_flag_id, _ = _report(config, "suspicious", age=2 * DAY)
    _, old_flag_id, _ = _report(config, "malicious", age=4 * DAY)
    for artifact_id in (benign_id, unsure_id, fresh_flag_id, old_flag_id):
        # Older than the in-use window: nothing is writing to these any more.
        _work(config, artifact_id, age=2 * 3600)

    _run(config)

    remaining = {path.name for path in config.dast_work_root.iterdir()}
    assert remaining == {fresh_flag_id}


def test_a_directory_being_written_to_is_left_alone(tmp_path: Path) -> None:
    """A report for an artifact does not mean nothing is using its directory.

    The same artifact is analysed again when a policy changes, and the second run
    writes where the first one did. Removing it would pull the directory out from
    under a running adapter.
    """

    config = _config(tmp_path)
    _, benign_id, _ = _report(config, "benign", age=60)
    running = _work(config, benign_id, age=60)
    _, done_id, _ = _report(config, "benign", age=60)
    finished = _work(config, done_id, age=2 * 3600)

    _run(config)

    assert running.exists()
    assert not finished.exists()


def test_work_nobody_reported_on_is_kept_until_it_is_clearly_abandoned(tmp_path: Path) -> None:
    config = _config(tmp_path)
    in_progress = _work(config, str(uuid.uuid4()), age=600)
    abandoned = _work(config, str(uuid.uuid4()), age=2 * DAY)

    _run(config)

    assert in_progress.exists()
    assert not abandoned.exists()


def test_analysis_inputs_go_once_the_report_exists(tmp_path: Path) -> None:
    config = _config(tmp_path)
    tree = config.extracted_root / "npm_malicious_intent_example-pkg_10.0.3"
    (tree / "package").mkdir(parents=True)
    _, done_id, _ = _report(config, "benign", age=60, adopted_root=tree)
    (config.prepared_root / done_id / "package").mkdir(parents=True)
    waiting = config.prepared_root / str(uuid.uuid4())
    waiting.mkdir()
    _touch(waiting, 60)

    _run(config)

    assert not (config.prepared_root / done_id).exists()
    assert not tree.exists()
    assert waiting.exists()


def test_quarantined_archives_are_kept_by_verdict(tmp_path: Path) -> None:
    config = _config(tmp_path)
    kept_flag = _report(config, "malicious", age=10 * DAY)[2]
    gone_flag = _report(config, "suspicious", age=31 * DAY)[2]
    kept_other = _report(config, "benign", age=2 * DAY)[2]
    gone_other = _report(config, "insufficient_evidence", age=4 * DAY)[2]
    queued = uuid.uuid4().hex * 2
    for digest in (kept_flag, gone_flag, kept_other, gone_other, queued):
        archive = config.quarantine_root / digest
        archive.write_bytes(b"archive")
        archive.chmod(0o400)
        _touch(archive, 60)

    _run(config)

    remaining = {path.name for path in config.quarantine_root.iterdir()}
    assert remaining == {kept_flag, kept_other, queued}


def test_an_archive_a_flagged_rerun_names_keeps_the_longer_window(tmp_path: Path) -> None:
    config = _config(tmp_path)
    digest = uuid.uuid4().hex * 2
    _report(config, "benign", age=10 * DAY, sha=digest)
    _report(config, "malicious", age=10 * DAY, sha=digest)
    (config.quarantine_root / digest).write_bytes(b"archive")

    _run(config)

    assert (config.quarantine_root / digest).exists()


def test_reports_are_never_deleted_and_compress_after_export_and_notify(tmp_path: Path) -> None:
    config = _config(tmp_path)
    ready, _, _ = _report(config, "benign", age=2 * DAY)
    not_exported, _, _ = _report(config, "benign", age=2 * DAY)
    not_notified, _, _ = _report(config, "malicious", age=2 * DAY)
    too_new, _, _ = _report(config, "benign", age=3600)
    original = json.loads(ready.read_text(encoding="utf-8"))

    def fingerprint(path: Path) -> list[int]:
        info = path.stat()
        return [info.st_size, info.st_mtime_ns]

    assert config.export_state is not None and config.notify_state is not None
    config.export_state.write_text(
        json.dumps({p.name: fingerprint(p) for p in (ready, not_notified, too_new)}),
        encoding="utf-8",
    )
    config.notify_state.write_text(
        json.dumps({"initialised": True, "seen": {ready.name: [], not_exported.name: []}}),
        encoding="utf-8",
    )

    # A year later nothing has been deleted either.
    result = prune_once(
        config, now=lambda: NOW + 365 * DAY, disk_usage=_disk(0.3), poster=Channel()
    )

    assert result.compressed == 1
    assert not ready.exists()
    packed = ready.with_name(ready.name + ".gz")
    with gzip.open(packed, "rt", encoding="utf-8") as handle:
        assert json.load(handle) == original
    assert not_exported.exists() and not_notified.exists() and too_new.exists()
    assert len(list(config.reports_root.iterdir())) == 4


def test_a_compressed_report_still_counts_for_retention(tmp_path: Path) -> None:
    """The index learns a report once, so compression cannot orphan its evidence rules."""

    config = _config(tmp_path)
    path, artifact_id, _ = _report(config, "suspicious", age=3600)
    with gzip.open(path.with_name(path.name + ".gz"), "wt", encoding="utf-8") as handle:
        handle.write(path.read_text(encoding="utf-8"))
    path.unlink()
    _work(config, artifact_id)

    _run(config)

    assert (config.dast_work_root / artifact_id).exists()


def test_the_disk_guard_pauses_analysis_and_lifts_only_its_own_pause(tmp_path: Path) -> None:
    config = _config(tmp_path)
    channel = Channel()

    first = _run(config, fraction=0.87, channel=channel)
    assert first.paused
    assert config.pause_file.read_text(encoding="utf-8").startswith(PAUSE_MARKER)
    assert "analysis paused" in channel.messages[-1]

    # Still full: no second pause message, a warning at most once an hour.
    _run(config, fraction=0.86, channel=channel)
    assert sum("analysis paused" in m for m in channel.messages) == 1

    resumed = _run(config, fraction=0.75, channel=channel)
    assert not resumed.paused
    assert not config.pause_file.exists()
    assert "analysis resumed" in channel.messages[-1]

    # A pause an operator (or the budget brake) wrote is never lifted here.
    config.pause_file.write_text("paused by operator\n", encoding="utf-8")
    _run(config, fraction=0.10, channel=channel)
    assert config.pause_file.exists()


def test_the_data_disk_warns_from_its_own_threshold(tmp_path: Path) -> None:
    """A disk that sits above the 70% default warns every hour; the threshold is settable."""

    from hyena_worker import cli

    thresholds = cli._disk_thresholds(
        argparse.Namespace(
            disk_warn_percent=80.0, disk_pause_percent=90.0, disk_resume_percent=85.0
        )
    )
    assert thresholds == {"disk_warn": 0.8, "disk_pause": 0.9, "disk_resume": 0.85}
    config = _config(tmp_path, **thresholds)

    quiet = Channel()
    _run(config, fraction=0.79, channel=quiet)
    assert not any("Disk" in m for m in quiet.messages)

    loud = Channel()
    result = _run(_config(tmp_path / "again", **thresholds), fraction=0.80, channel=loud)
    assert not result.paused
    assert any("Disk 80%" in m for m in loud.messages)
    # A warning above the pause would never be reached.
    with pytest.raises(ValueError):
        _config(tmp_path, disk_warn=0.95, disk_pause=0.9, disk_resume=0.85)


def test_the_boot_disk_warns_but_never_pauses(tmp_path: Path) -> None:
    """Pausing analysis frees nothing on the disk the container images live on."""

    config = _config(tmp_path, system_disk_path=tmp_path)
    channel = Channel()
    readings = {config.workspace: 0.30, tmp_path: 0.88}
    total = 10 * 1024**3

    def usage(path: Path) -> DiskUsage:
        used = int(total * readings[path])
        return DiskUsage(total, used, total - used)

    results = [
        prune_once(config, now=lambda: NOW, disk_usage=usage, poster=channel) for _ in range(2)
    ]

    assert not any(result.paused for result in results) and not config.pause_file.exists()
    assert len(channel.messages) == 1
    assert "Boot disk 88%" in channel.messages[0]


def test_a_warning_is_rate_limited(tmp_path: Path) -> None:
    config = _config(tmp_path)
    channel = Channel()
    for _ in range(3):
        _run(config, fraction=0.72, channel=channel)

    assert len(channel.messages) == 1
    assert "Disk 72%" in channel.messages[0]


def test_a_stalled_queue_raises_one_alert_an_hour(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _report(config, "benign", age=45 * 60)
    channel = Channel()

    _run(config, channel=channel, pending_jobs=lambda: 12)
    _run(config, channel=channel, pending_jobs=lambda: 12)

    assert len(channel.messages) == 1
    assert "12 jobs waiting" in channel.messages[0] and "45 minutes ago" in channel.messages[0]
    # An empty queue is not a stall.
    quiet = _config(tmp_path / "quiet")
    _report(quiet, "benign", age=45 * 60)
    other = Channel()
    _run(quiet, channel=other, pending_jobs=lambda: 0)
    assert other.messages == []


def test_only_this_deployments_names_are_touched(tmp_path: Path) -> None:
    config = _config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    foreign = config.dast_work_root / "operator-notes"
    foreign.mkdir()
    _touch(foreign, 30 * DAY)
    link = config.dast_work_root / str(uuid.uuid4())
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not available here")
    os.utime(link, (NOW - 30 * DAY, NOW - 30 * DAY), follow_symlinks=False)

    _run(config)

    assert foreign.exists()
    assert not link.exists() and not link.is_symlink()
    assert (outside / "keep.txt").exists()


def test_the_legacy_shared_layout_ages_out(tmp_path: Path) -> None:
    config = _config(tmp_path)
    logs = config.dast_work_root / "logs"
    old = logs / "20260913-133847-2394060"
    new = logs / "20260101-000001-2"
    old.mkdir(parents=True)
    new.mkdir(parents=True)
    _touch(old, 2 * DAY)
    _touch(new, 600)

    _run(config)

    assert not old.exists() and new.exists()


def test_a_staging_copy_left_by_a_stopped_preparer_ages_out(tmp_path: Path) -> None:
    config = _config(tmp_path)
    staging = config.prepared_root / ".source"
    staging.mkdir()
    fresh = staging / f"{uuid.uuid4().hex * 2}-{uuid.uuid4().hex}.archive"
    fresh.write_bytes(b"archive")
    _touch(fresh, 60)
    stale = staging / f"{uuid.uuid4().hex * 2}.archive"
    stale.write_bytes(b"archive")
    stale.chmod(0o400)
    _touch(stale, 2 * DAY)

    _run(config)

    assert fresh.exists()
    assert not stale.exists()


def test_the_command_line_shortens_retention(tmp_path: Path) -> None:
    from hyena_worker import cli

    config = _config(tmp_path)
    args = argparse.Namespace(
        retain_flagged_evidence_hours=24.0,
        retain_flagged_artifact_hours=None,
        retain_other_artifact_hours=6.0,
        compress_reports_after_hours=3.0,
    )
    windows = cli._retention(args)

    assert windows == {
        "flagged_evidence_seconds": 86_400.0,
        "other_artifact_seconds": 21_600.0,
        "compress_after_seconds": 10_800.0,
    }
    shortened = _config(tmp_path, **windows)
    assert shortened.flagged_artifact_seconds == config.flagged_artifact_seconds


def test_the_command_line_moves_the_disk_pause(tmp_path: Path) -> None:
    from hyena_worker import cli

    args = argparse.Namespace(disk_pause_percent=90.0, disk_resume_percent=85.0)
    thresholds = cli._disk_thresholds(args)

    assert thresholds == {"disk_pause": 0.9, "disk_resume": 0.85}
    moved = _config(tmp_path, **thresholds)
    assert (moved.disk_pause, moved.disk_resume) == (0.9, 0.85)
    assert (
        cli._disk_thresholds(argparse.Namespace(disk_pause_percent=None, disk_resume_percent=None))
        == {}
    )
    # A resume at or above the pause would lift the pause it just wrote.
    with pytest.raises(ValueError):
        _config(
            tmp_path,
            **cli._disk_thresholds(
                argparse.Namespace(disk_pause_percent=88.0, disk_resume_percent=90.0)
            ),
        )


def test_the_pypi_relay_cache_keeps_only_the_last_hour(tmp_path: Path) -> None:
    """The relay's downloads grow without limit when nothing removes them.
    Each can be fetched again against its sha256, so an hour unused is enough."""

    cache = tmp_path / "workspace" / "data" / "pypi-relay" / "cache"
    cache.mkdir(parents=True)
    config = _config(tmp_path, relay_cache_root=cache)
    recent = cache / ("a" * 64)
    recent.write_bytes(b"wheel")
    _touch(recent, 1_800)
    stale = cache / ("b" * 64)
    stale.write_bytes(b"wheel")
    _touch(stale, 3_700)
    partial = cache / f".{'c' * 64}.tmp"
    partial.write_bytes(b"half")
    _touch(partial, 3_700)
    npm_recent = cache / f"npm-sha512-{'d' * 128}"
    npm_recent.write_bytes(b"tarball")
    _touch(npm_recent, 1_800)
    npm_stale = cache / f"npm-sha1-{'e' * 40}"
    npm_stale.write_bytes(b"tarball")
    _touch(npm_stale, 3_700)
    foreign = cache / "operator-notes.txt"
    foreign.write_text("keep", encoding="utf-8")
    _touch(foreign, 30 * DAY)

    _run(config)

    assert recent.exists() and foreign.exists() and npm_recent.exists()
    assert not stale.exists() and not partial.exists() and not npm_stale.exists()


def test_without_a_relay_cache_nothing_changes(tmp_path: Path) -> None:
    config = _config(tmp_path, relay_cache_root=tmp_path / "missing")

    assert _run(config).removed == 0


def _collected_report(config: PruneConfig, ecosystem: str, *, age: float, lag: float) -> None:
    report_id = str(uuid.uuid4())
    collected = NOW - age
    path = config.reports_root / f"{report_id}.json"
    path.write_text(
        json.dumps(
            {
                "report_id": report_id,
                "created_at": _iso(collected),
                "artifact": {
                    "artifact_id": str(uuid.uuid4()),
                    "sha256": uuid.uuid4().hex * 2,
                    "package": {"ecosystem": ecosystem, "name": "fixture", "version": "1.0.0"},
                    "published_at": _iso(collected - lag),
                    "collected_at": _iso(collected),
                },
                "final_verdict": {"label": "benign"},
            }
        ),
        encoding="utf-8",
    )
    _touch(path, age)


def test_collection_falling_days_behind_publication_raises_one_alert(tmp_path: Path) -> None:
    """npm collected days after publication must not go unmentioned."""

    config = _config(tmp_path)
    for _ in range(25):
        _collected_report(config, "npm", age=600, lag=96 * 3_600)
        _collected_report(config, "pypi", age=600, lag=600)
    channel = Channel()

    _run(config, channel=channel)
    _run(config, channel=channel)

    assert len(channel.messages) == 1
    assert "npm collection lag 96 hours" in channel.messages[0]


def test_a_short_lag_or_too_few_reports_stays_quiet(tmp_path: Path) -> None:
    config = _config(tmp_path)
    for _ in range(25):
        _collected_report(config, "pypi", age=600, lag=3_600)
    for _ in range(5):
        _collected_report(config, "npm", age=600, lag=96 * 3_600)
    # Old reports are outside the window whatever their lag.
    for _ in range(25):
        _collected_report(config, "npm", age=5 * 3_600, lag=96 * 3_600)
    channel = Channel()

    _run(config, channel=channel)

    assert channel.messages == []
