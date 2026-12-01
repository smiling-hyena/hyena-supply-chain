"""A PATH search is one execution, not one per directory tried."""

from modules.dast.runtime.PyPI.backend.app.collectors import _collapse_path_search
from modules.dast.runtime.PyPI.backend.app.schemas import NormalizedEvent


def _exec(pid: int, exe: str, argv: list[str], at: str) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=at,
        source="gvisor",
        category="process",
        type="process.exec",
        stage="build",
        pid=pid,
        ppid=3,
        data={"exe": exe, "argv": argv, "errno": 0, "failed": False},
    )


def test_pypi_path_search_collapses_into_its_last_path() -> None:
    shell = ["sh", "-c", "uname -a"]
    events = [
        _exec(10, "/tmp/pip-build-env-x/overlay/bin/sh", shell, "t1"),
        _exec(10, "/usr/local/bin/sh", shell, "t2"),
        NormalizedEvent(
            source="gvisor", category="network", type="network.connect", stage="build", pid=10
        ),
        _exec(10, "/usr/bin/sh", shell, "t3"),
        # Another process running the same command is another execution.
        _exec(12, "/usr/bin/sh", shell, "t4"),
        # The same pid exec'ing something else is the program itself acting.
        _exec(10, "/usr/bin/uname", ["uname", "-a"], "t5"),
    ]

    out = _collapse_path_search(events)
    execs = [e for e in out if e.type == "process.exec"]

    assert [(e.pid, e.data["exe"]) for e in execs] == [
        (10, "/usr/bin/sh"),
        (12, "/usr/bin/sh"),
        (10, "/usr/bin/uname"),
    ]
    assert execs[0].timestamp == "t1"
    assert execs[0].data["tried_paths"] == [
        "/tmp/pip-build-env-x/overlay/bin/sh",
        "/usr/local/bin/sh",
    ]
    assert "tried_paths" not in execs[1].data
    assert any(e.type == "network.connect" for e in out)
