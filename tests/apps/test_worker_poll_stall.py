"""A poller that fails every pass must say so.

It caught each failure so a bad feed read could not end it, and the Pod only hears about
a role that exits: discovery could fail every pass for hours and no alert went out.
Now it exits after a run of failed passes and the Pod reports that at once.
"""

from __future__ import annotations

import argparse
import logging
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from hyena_worker import cli, pod

from tests.apps.test_worker_pod import _Clock, _Spawner


@dataclass
class _Source:
    unresolved: list[tuple[str, str]] = field(default_factory=list)
    pypi_ledger: dict[str, object] = field(default_factory=dict)
    pypi_head: tuple[str, ...] = ()


@dataclass
class _Poller:
    outcomes: list[object]
    source: _Source = field(default_factory=_Source)
    calls: int = 0

    def poll_once(self) -> tuple[int, int]:
        outcome = self.outcomes[min(self.calls, len(self.outcomes) - 1)]
        self.calls += 1
        if isinstance(outcome, Exception):
            raise outcome
        return outcome  # type: ignore[return-value]


def _run(monkeypatch: pytest.MonkeyPatch, poller: _Poller, *, passes: int, limit: int = 3) -> int:
    monkeypatch.setattr(cli, "Poller", lambda **_kwargs: poller)
    monkeypatch.setattr(cli, "RegistryDiscoverySource", lambda **_kwargs: poller.source)
    monkeypatch.setattr(cli, "DatabaseCheckpointStore", lambda **_kwargs: None)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)
    args = argparse.Namespace(
        npm=10, pypi=10, max_iterations=passes, interval_seconds=0, max_failed_passes=limit
    )
    return cli._run_poller(args, sessions=None)  # type: ignore[arg-type]


def test_a_run_of_failed_passes_ends_the_poller_with_the_stall_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poller = _Poller(outcomes=[OSError("404")])

    assert _run(monkeypatch, poller, passes=10, limit=3) == cli.DISCOVERY_STALLED_EXIT_CODE
    assert poller.calls == 3


def test_a_pass_that_works_resets_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    failure = OSError("transient")
    poller = _Poller(outcomes=[failure, failure, (5, 0), failure, failure, (5, 0)])

    assert _run(monkeypatch, poller, passes=6, limit=3) == 0


def test_skipped_names_are_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    poller = _Poller(outcomes=[(1, 0)])
    poller.source.unresolved = [("gone-pkg", "registry metadata returned status 404")]

    with caplog.at_level(logging.WARNING):
        _run(monkeypatch, poller, passes=1)

    assert "gone-pkg (registry metadata returned status 404)" in caplog.text


def test_the_codes_agree() -> None:
    assert cli.DISCOVERY_STALLED_EXIT_CODE == pod.DISCOVERY_STALLED_EXIT_CODE


def test_a_stalled_poller_is_reported_the_first_time() -> None:
    """It ran for half an hour, so the crash count alone would never reach the threshold."""

    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
        failures_before_alert=3,
        settle=600,
    )
    supervisor.add(pod.Daemon("poll", ("hyena-worker", "poll")))
    supervisor.step()

    clock.now = 1_800
    spawner.started[-1][1].code = pod.DISCOVERY_STALLED_EXIT_CODE
    supervisor.step()

    assert told == [("poll", pod.DISCOVERY_STALLED_EXIT_CODE, 1, False)]
    clock.now += 5
    supervisor.step()
    assert spawner.names() == ["poll", "poll"]  # and it is started again


def test_an_ordinary_exit_after_settling_is_still_not_reported() -> None:
    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
        settle=600,
    )
    supervisor.add(pod.Daemon("poll", ("hyena-worker", "poll")))
    supervisor.step()

    clock.now = 1_800
    spawner.started[-1][1].code = 1
    supervisor.step()

    assert told == []


def test_the_stall_alert_says_what_stopped() -> None:
    text = pod.daemon_alert_text(
        "poll", pod.DISCOVERY_STALLED_EXIT_CODE, 1, periodic=False, logs=Path("/workspace/logs")
    )

    assert "consecutive collection round failures" in text
    assert "No new packages are coming in" in text
    assert "poll.log" in text


def _pypi_ledger() -> dict[str, object]:
    return {
        "rows_per_feed": {"packages.xml": 40, "updates.xml": 100},
        "taken_per_feed": {"packages.xml": 5, "updates.xml": 5},
        "skipped": {"no_project_link": 0, "invalid_name": 0, "duplicate": 3},
    }


def test_each_pass_logs_what_the_pypi_feeds_gave(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    poller = _Poller(outcomes=[(1, 0)])
    poller.source.pypi_ledger = _pypi_ledger()
    poller.source.pypi_head = ("pypi-rss-new-a", "pypi-rss-update-b")

    with caplog.at_level(logging.INFO):
        _run(monkeypatch, poller, passes=1)

    assert "pypi feeds: read {'packages.xml': 40, 'updates.xml': 100}" in caplog.text


def test_a_pypi_head_that_never_moves_is_warned_about(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The feeds were read, and nothing new came off them."""

    poller = _Poller(outcomes=[(0, 10)])
    poller.source.pypi_ledger = _pypi_ledger()
    poller.source.pypi_head = ("pypi-rss-new-a", "pypi-rss-update-b")

    with caplog.at_level(logging.WARNING):
        _run(monkeypatch, poller, passes=cli.PYPI_UNCHANGED_WARN_PASSES + 1)

    assert "new PyPI releases are not reaching the queue" in caplog.text


def test_a_moving_pypi_head_is_not(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    poller = _Poller(outcomes=[(1, 0)])
    poller.source.pypi_ledger = _pypi_ledger()
    poll_once = poller.poll_once

    def moving_head() -> tuple[int, int]:
        poller.source.pypi_head = (f"pypi-rss-new-{poller.calls}",)
        return poll_once()

    monkeypatch.setattr(poller, "poll_once", moving_head)

    with caplog.at_level(logging.WARNING):
        _run(monkeypatch, poller, passes=cli.PYPI_UNCHANGED_WARN_PASSES * 2)

    assert "not reaching the queue" not in caplog.text
