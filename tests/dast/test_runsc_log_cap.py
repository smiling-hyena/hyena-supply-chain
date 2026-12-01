"""The runsc strace directory stays under a size cap, without touching a run in progress.

Provisioning bounds the directory by age only. A plane that runs DAST on nearly every
package can write enough in a short time to fill its disk; every
pre-flight after that fails. Both runtimes now run a size cap before each analysis.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
RUNTIME = REPOSITORY_ROOT / "modules" / "dast" / "runtime"
CAP_SCRIPT = RUNTIME / "scripts" / "cap-runsc-logs.sh"

linux_only = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bash") is None,
    reason="runtime shell tests run on Linux (analysis VM), not on the Windows host",
)


def _file(directory: Path, name: str, megabytes: int, age_minutes: float) -> Path:
    path = directory / name
    path.write_bytes(b"\0" * (megabytes * 1024 * 1024))
    stamp = time.time() - age_minutes * 60
    os.utime(path, (stamp, stamp))
    return path


def _cap(directory: Path, cap_mb: int, min_age: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(CAP_SCRIPT)],
        env={
            **os.environ,
            "RUNSC_LOG_DIR": str(directory),
            "HYENA_RUNSC_LOG_CAP_MB": str(cap_mb),
            "HYENA_RUNSC_LOG_MIN_AGE_MIN": str(min_age),
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@linux_only
def test_over_the_cap_the_oldest_files_go_first(tmp_path: Path) -> None:
    oldest = _file(tmp_path, "oldest.txt", 2, 300)
    older = _file(tmp_path, "older.txt", 2, 200)
    old = _file(tmp_path, "old.txt", 2, 100)

    result = _cap(tmp_path, cap_mb=4)

    assert result.returncode == 0
    assert not oldest.exists()
    assert older.exists() and old.exists()
    assert "removed 1 file(s)" in result.stdout


@linux_only
def test_a_file_a_run_may_still_be_writing_is_never_removed(tmp_path: Path) -> None:
    """An analysis is bounded at a few minutes; nothing younger than the minimum age goes."""

    recent = _file(tmp_path, "recent.txt", 3, 5)
    stale = _file(tmp_path, "stale.txt", 3, 90)

    result = _cap(tmp_path, cap_mb=1)

    assert result.returncode == 0
    assert recent.exists()
    assert not stale.exists()
    assert "still over the cap" in result.stderr


@linux_only
def test_under_the_cap_nothing_is_touched(tmp_path: Path) -> None:
    kept = _file(tmp_path, "kept.txt", 1, 500)

    result = _cap(tmp_path, cap_mb=4)

    assert result.returncode == 0 and result.stdout == ""
    assert kept.exists()


@linux_only
def test_a_missing_directory_is_not_a_failure(tmp_path: Path) -> None:
    assert _cap(tmp_path / "absent", cap_mb=1).returncode == 0


def test_both_runtimes_cap_the_directory_before_each_analysis() -> None:
    run_sh = (RUNTIME / "npm" / "run.sh").read_text(encoding="utf-8")
    cap = run_sh.index("bash ../scripts/cap-runsc-logs.sh || true")
    # Before the free-space check that exits 75: after it, a disk the logs had filled
    # failed every run before the cap could free it. A failure never stops
    # the run, and it runs once.
    assert cap < run_sh.index('MIN_FREE_MB="${DAST_MIN_FREE_MB:-2048}"')
    assert run_sh.count("../scripts/cap-runsc-logs.sh || true") == 1

    package = (RUNTIME / "PyPI" / "backend" / "app" / "package.py").read_text(encoding="utf-8")
    body = package[package.index("def analyze_package(") :]
    assert "cap_runsc_logs(settings.runsc_log_dir)" in body.split("def ", 2)[1]
    assert '/ "scripts" / "cap-runsc-logs.sh"' in package


def test_the_cap_script_is_in_the_shared_scripts_root() -> None:
    """The runtime sync pushes the scripts root to the VM, so the script goes with it."""

    text = CAP_SCRIPT.read_bytes()
    assert b"\r\n" not in text
    assert text.startswith(b"#!/usr/bin/env bash\n")
    assert b"-mmin +" in text  # the minimum age guard


def test_npm_drops_its_collected_runsc_logs() -> None:
    """PyPI already removed the logs it archived; npm left every one behind."""

    run_sh = (RUNTIME / "npm" / "run.sh").read_text(encoding="utf-8")
    collect = next(line for line in run_sh.splitlines() if "gvisor-strace.py collect" in line)
    assert "--remove-sources" in collect


def test_the_traced_runtime_writes_only_the_syscalls_its_readers_use() -> None:
    """Without --mode supplemental, --strace wrote every syscall: a large log per run once
    npm installed dependency trees, which could fill a disk quickly."""

    for script in (RUNTIME / "npm" / "setup.sh", RUNTIME / "PyPI" / "scripts" / "setup_ubuntu.sh"):
        calls = [
            line
            for line in script.read_text(encoding="utf-8").splitlines()
            if "configure_runsc_trace.py" in line and not line.lstrip().startswith("#")
        ]
        assert calls, script
        assert all("--mode supplemental" in line for line in calls), script


def test_the_pre_run_cap_uses_the_shared_limits() -> None:
    """run.sh and PyPI call the script with no limits of their own. With a large
    size limit and a long age the pre-run cap could not free a disk that fills quickly;
    the minimum age still keeps the log of a run in progress."""

    script = (RUNTIME / "scripts" / "cap-runsc-logs.sh").read_text(encoding="utf-8")
    assert 'cap_mb="${HYENA_RUNSC_LOG_CAP_MB:-2048}"' in script
    assert 'min_age_min="${HYENA_RUNSC_LOG_MIN_AGE_MIN:-15}"' in script


def test_provisioning_caps_the_directory_every_minute() -> None:
    setup = (RUNTIME / "PyPI" / "scripts" / "setup_ubuntu.sh").read_text(encoding="utf-8")
    npm_setup = (RUNTIME / "npm" / "setup.sh").read_text(encoding="utf-8")
    installer = (RUNTIME / "scripts" / "install-runsc-log-cleanup.sh").read_text(encoding="utf-8")
    assert "install-runsc-log-cleanup.sh" in setup
    assert "install-runsc-log-cleanup.sh" in npm_setup
    assert 'chown "$user" "$root"' in installer
    cron = installer[installer.index("cat > /etc/cron.d/hyena-dast-runsc-logs") :]
    line = next(line for line in cron.splitlines() if line.startswith("* * * * * root "))
    # The limits are the script's own, so the cron and the pre-run cap agree.
    assert "HYENA_RUNSC_LOG_CAP_MB" not in line and "HYENA_RUNSC_LOG_MIN_AGE_MIN" not in line
    # The cron runs the checked-out script, so a runtime sync updates it without re-running setup.
    assert line.endswith("$here/cap-runsc-logs.sh >/dev/null 2>&1")


def test_the_cap_skips_files_in_directories_it_cannot_write() -> None:
    script = (RUNTIME / "scripts" / "cap-runsc-logs.sh").read_text(encoding="utf-8")
    assert '[ -w "${path%/*}" ] || continue' in script
