"""The daemons' logs leave with the results, because nothing else can read them.

A hosted Pod may have no shell and its API may serve no logs. A package that never
produces a report is hard to diagnose when the explaining line sits in a file nobody can
reach. These cover that case: nothing analysed, and the bucket saying why anyway.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from hyena_worker.export import (
    LOG_TAIL_BYTES,
    ExportConfig,
    export_once,
    log_tails,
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


def _program(command: list[str]) -> str:
    return Path(command[0]).name.split(".")[0]


class _Response:
    def read(self) -> bytes:
        return b'{"name": "fixture"}'

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _Recorder:
    def __init__(self) -> None:
        self.uploads: list[Any] = []

    def __call__(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if _program(command) == "openssl":
            Path(command[command.index("-out") + 1]).write_bytes(b"encrypted")
        if _program(command) == "gcloud":
            return subprocess.CompletedProcess(command, 0, stdout=b"ya29.fixture-token\n")
        return subprocess.CompletedProcess(command, 0)

    def opener(self, request: Any, timeout: float) -> Any:
        self.uploads.append(request)
        return _Response()


def _logs(tmp_path: Path, **files: str) -> Path:
    root = tmp_path / "logs"
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        (root / name.replace("_", ".")).write_text(text, encoding="utf-8")
    return root


def test_log_tails_travel_with_the_reports(tmp_path: Path) -> None:
    logs = _logs(
        tmp_path,
        analyze_log="claimed one job\nTraceback: something\n",
        postgres_log="ready\n",
        notes_txt="not a log file\n",
    )
    config = _config(tmp_path, log_root=logs)
    report = config.reports_root / "one.json"
    report.write_text(json.dumps({"report_id": "one"}), encoding="utf-8")
    recorder = _Recorder()

    result = export_once(config, run=recorder, opener=recorder.opener)

    assert set(result.uploaded) == {
        "reports/one.json",
        "logs/analyze.log.tail",
        "logs/postgres.log.tail",
    }


def test_only_the_end_of_a_long_log_travels(tmp_path: Path) -> None:
    """A whole analyze.log from a large cycle is big."""

    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "analyze.log").write_bytes(b"x" * (LOG_TAIL_BYTES + 5000) + b"THE-END")
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    tails = log_tails(_config(tmp_path, log_root=logs), scratch)

    assert len(tails) == 1
    kept = tails[0][0].read_bytes()
    assert len(kept) == LOG_TAIL_BYTES
    assert kept.endswith(b"THE-END")


def test_a_pass_with_no_new_report_still_carries_the_logs(tmp_path: Path) -> None:
    """The case this exists for: nothing analysed, and before this, a silent bucket."""

    config = _config(tmp_path, log_root=_logs(tmp_path, analyze_log="refused to start\n"))
    recorder = _Recorder()

    result = export_once(config, run=recorder, opener=recorder.opener)

    assert result.reports == 0
    assert result.object_name is not None
    # Named for what it carries: a run of `logs-*` says nothing was being analysed.
    assert result.object_name.startswith("logs-")
    assert result.uploaded == ("logs/analyze.log.tail",)
    # No report was sent, so nothing may be recorded as sent.
    assert config.state_path.exists() is False


def test_nothing_at_all_uploads_nothing(tmp_path: Path) -> None:
    recorder = _Recorder()

    result = export_once(_config(tmp_path), run=recorder, opener=recorder.opener)

    assert (result.reports, result.object_name) == (0, None)
    assert recorder.uploads == []
