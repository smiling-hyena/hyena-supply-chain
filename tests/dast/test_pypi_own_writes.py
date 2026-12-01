"""The PyPI runtime's own writes are not the package writing outside its directory.

Live reports since the function-level sweep arrived listed the sweep's
progress logs, the probe's marked /tmp paths and pip's build-hook exchange files as
`file.write_outside_site`, and the model cited them in PyPI verdicts ("the package writes
files outside its own directory, which is suspicious"). Everything else in /tmp stays
reportable -- /tmp is where a dropper lands.
"""

from __future__ import annotations

import pytest
from PyPI.backend.app import collectors, runner_source


@pytest.mark.parametrize(
    "path",
    [
        f"/workspace/{runner_source.IMPORT_SWEEP_LOG_NAME}",
        f"/workspace/{runner_source.CALL_SWEEP_CANDIDATES_NAME}",
        f"/workspace/{runner_source.CALL_SWEEP_PROGRESS_NAME}",
        f"/workspace/{runner_source.CALL_SWEEP_RESULTS_NAME}",
        "/tmp/.dast-probe-18",
        "/tmp/.dast-probe-19.tmp",
        "/tmp/.dast-probe-18-journal",
        "/tmp/tmpymxheoyi/input.json",
        "/tmp/tmp9irealfi/output.json",
    ],
)
def test_the_runtimes_own_writes_are_not_outside_site(path: str) -> None:
    assert not collectors._outside_package_dir(path)


@pytest.mark.parametrize(
    "path",
    [
        "/tmp/payload.sh",
        "/tmp/_y36yj22",
        "/tmp/tmpymxheoyi/evil.sh",
        "/tmp/tmpXX/input.json",
        "/tmp/tmpymxheoyi/nested/input.json",
        "/workspace/payload.sh",
        "/workspace/_call-progress.jsonl.bak",
    ],
)
def test_everything_else_outside_the_package_stays_reportable(path: str) -> None:
    assert collectors._outside_package_dir(path)


def test_the_probe_prefix_matches_the_sweep_source() -> None:
    """The sweep script is generated text, so its prefix is pinned here rather than imported."""

    assert 'PROBE_PATH_PREFIX = "/tmp/.dast-probe"' in runner_source.call_sweep_source()
