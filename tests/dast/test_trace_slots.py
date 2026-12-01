"""Trace slots: what lets two DAST runs share a sandbox VM without sharing a collector.

A traced gVisor runtime streams every container's events to the one socket its session
names. Two analyses on one runtime would therefore mix their events, which is why DAST
ran serially. A slot is a separate traced runtime with its own session, socket and lock.
These cover the three places that must agree about slots -- the registration, the npm
collector and the PyPI collector -- and the property that matters most: a run's events
come only from its own slot.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
RUNTIME = REPOSITORY_ROOT / "modules" / "dast" / "runtime"
SESSION = RUNTIME / "npm" / "sandbox" / "session.json"
POSIX = os.name == "posix" and shutil.which("flock") is not None

spec = importlib.util.spec_from_file_location(
    "configure_runsc_trace", RUNTIME / "scripts" / "configure_runsc_trace.py"
)
assert spec is not None and spec.loader is not None
configure_runsc_trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(configure_runsc_trace)


# --- registration ------------------------------------------------------------------------


def test_one_slot_is_exactly_the_serial_configuration() -> None:
    serial = configure_runsc_trace.configure({}, "/repo/session.json")

    assert set(serial["runtimes"]) == {"runsc", "runsc-trace"}
    assert configure_runsc_trace.slot_table(1) == (
        "runsc-trace /tmp/gvisor_events.sock /tmp/dast-gvisor-events.lock\n"
    )


def test_each_slot_has_its_own_session_and_the_same_isolation_flags() -> None:
    config = {
        "runtimes": {"runsc-trace": {"path": "/usr/bin/runsc", "runtimeArgs": ["--ignore-cgroups"]}}
    }

    updated = configure_runsc_trace.configure(
        config, "/repo/session.json", slot_sessions=["/etc/hyena-dast/session-slot1.json"]
    )

    base = updated["runtimes"]["runsc-trace"]["runtimeArgs"]
    slot = updated["runtimes"]["runsc-trace-slot1"]["runtimeArgs"]
    assert "--pod-init-config=/repo/session.json" in base
    assert "--pod-init-config=/etc/hyena-dast/session-slot1.json" in slot
    # Everything but the session is the same: the limits and the isolation are what
    # the attestation describes, and a slot must not differ in either.
    strip = [arg for arg in base if not arg.startswith("--pod-init-config")]
    assert strip == [arg for arg in slot if not arg.startswith("--pod-init-config")]
    # --ignore-cgroups drops the resource limits, so it is removed from both.
    assert "--ignore-cgroups" not in base
    assert "--ignore-cgroups" not in slot


def test_lowering_the_slot_count_removes_the_extra_runtimes() -> None:
    three = configure_runsc_trace.configure(
        {}, "/s", slot_sessions=["/d/session-slot1.json", "/d/session-slot2.json"]
    )
    assert {"runsc-trace-slot1", "runsc-trace-slot2"} <= set(three["runtimes"])

    one = configure_runsc_trace.configure(three, "/s")

    assert not any(name.startswith("runsc-trace-slot") for name in one["runtimes"])
    assert "runsc-trace" in one["runtimes"]


def test_registration_is_idempotent() -> None:
    sessions = ["/d/session-slot1.json"]
    once = configure_runsc_trace.configure({}, "/s", slot_sessions=sessions)
    twice = configure_runsc_trace.configure(
        json.loads(json.dumps(once)), "/s", slot_sessions=sessions
    )

    assert once == twice


def test_a_slot_session_differs_from_the_base_only_in_its_socket() -> None:
    base = json.loads(SESSION.read_text(encoding="utf-8"))

    derived = configure_runsc_trace.slot_session(base, "/tmp/gvisor_events-slot2.sock")

    [sink] = [s for s in derived["trace_session"]["sinks"] if s["name"] == "remote"]
    assert sink["config"]["endpoint"] == "/tmp/gvisor_events-slot2.sock"
    assert derived["trace_session"]["points"] == base["trace_session"]["points"]
    # The base session on disk is untouched.
    assert (
        json.loads(SESSION.read_text(encoding="utf-8"))["trace_session"]["sinks"][0]["config"][
            "endpoint"
        ]
        == "/tmp/gvisor_events.sock"
    )


def test_slot_names_never_reuse_the_base_socket() -> None:
    names = [configure_runsc_trace.slot_names(index) for index in range(8)]

    for column in range(3):
        assert len({name[column] for name in names}) == 8


# --- the setup scripts and the npm run agree -------------------------------------------


def test_both_setup_scripts_register_the_same_slot_count() -> None:
    npm_setup = (RUNTIME / "npm" / "setup.sh").read_text(encoding="utf-8")
    pypi_setup = (RUNTIME / "PyPI" / "scripts" / "setup_ubuntu.sh").read_text(encoding="utf-8")

    for script in (npm_setup, pypi_setup):
        assert '--slots "${HYENA_DAST_TRACE_SLOTS:-1}"' in script


def test_the_npm_run_starts_the_container_on_the_slot_its_collector_owns() -> None:
    run = (RUNTIME / "npm" / "run.sh").read_text(encoding="utf-8")

    assert 'export GVISOR_TRACE_RUNTIME_OUT="$LOGDIR/trace-runtime"' in run
    selection = run[
        run.index("GVISOR_TRACE_RUNTIME_OUT") : run.index(
            'docker create --runtime="$SANDBOX_RUNTIME"'
        )
    ]
    # A slot runtime proves the resource limits itself before package code runs.
    assert 'SANDBOX_RUNTIME="$TRACE_RUNTIME"' in selection
    assert selection.index('SANDBOX_RUNTIME="$TRACE_RUNTIME"') < selection.index(
        'verify_resource_limits "$SANDBOX_RUNTIME"'
    )
    # A name that is not a slot runtime is not trusted as one.
    assert "runsc-trace-slot[0-9]*)" in selection


def _fake_collector(tmp_path: Path) -> Path:
    """Binds the endpoint it is given and waits, like the real collector."""

    binary = tmp_path / "fake-collector"
    binary.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import socket, sys, time
            endpoint = sys.argv[sys.argv.index("--endpoint") + 1]
            server = socket.socket(socket.AF_UNIX)
            server.bind(endpoint)
            server.listen(1)
            time.sleep(60)
            """
        ),
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return binary


@pytest.mark.skipif(not POSIX, reason="needs flock and Unix sockets")
def test_concurrent_npm_collectors_take_different_slots(tmp_path: Path) -> None:
    table = tmp_path / "trace-slots"
    table.write_text(
        "".join(
            f"{runtime} {tmp_path / f'slot{index}.sock'} {tmp_path / f'slot{index}.lock'}\n"
            for index, runtime in enumerate(("runsc-trace", "runsc-trace-slot1"))
        ),
        encoding="utf-8",
    )
    script = RUNTIME / "npm" / "collectors" / "gvisor-trace.sh"
    env = {
        **os.environ,
        "GVISOR_TRACE_SLOT_TABLE": str(table),
        "GVISOR_TRACE_COLLECTOR_BIN": str(_fake_collector(tmp_path)),
        "GVISOR_TRACE_LOCK_TIMEOUT_S": "1",
    }
    env.pop("GVISOR_TRACE_SOCKET", None)
    pids: list[str] = []
    try:
        chosen = []
        for index in range(2):
            out = tmp_path / f"runtime-{index}"
            started = subprocess.run(
                ["bash", str(script), "start", str(tmp_path / f"trace-{index}.json")],
                env={**env, "GVISOR_TRACE_RUNTIME_OUT": str(out)},
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert started.returncode == 0, started.stderr
            pids.append(started.stdout.strip())
            chosen.append(out.read_text(encoding="utf-8").strip())

        assert sorted(chosen) == ["runsc-trace", "runsc-trace-slot1"]
        assert (tmp_path / "slot0.sock").exists() and (tmp_path / "slot1.sock").exists()

        # Every slot busy: the third run waits, then says so instead of sharing a socket.
        third = subprocess.run(
            ["bash", str(script), "start", str(tmp_path / "trace-2.json")],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert third.returncode != 0
        assert "free gvisor trace slot" in third.stderr
    finally:
        for pid in pids:
            subprocess.run(["bash", str(script), "stop", pid], env=env, timeout=30)


# --- the PyPI collector -----------------------------------------------------------------


@pytest.fixture()
def pypi_collectors(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.syspath_prepend(str(RUNTIME))
    from modules.dast.runtime.PyPI.backend.app import collectors

    return collectors


def test_the_pypi_slot_table_is_read_and_junk_ignored(tmp_path: Path, pypi_collectors) -> None:
    table = tmp_path / "trace-slots"
    table.write_text(
        "runsc-trace /tmp/a.sock /tmp/a.lock\n"
        "\n"
        "runc /tmp/evil.sock /tmp/evil.lock\n"
        "runsc-trace-slot1 /tmp/b.sock /tmp/b.lock\n"
        "incomplete line\n",
        encoding="utf-8",
    )

    slots = pypi_collectors.read_trace_slots(table)

    assert [slot[0] for slot in slots] == ["runsc-trace", "runsc-trace-slot1"]
    assert pypi_collectors.read_trace_slots(tmp_path / "missing") == []


def test_one_slot_keeps_the_single_socket_behaviour(tmp_path: Path, pypi_collectors) -> None:
    collector = pypi_collectors.GvisorRemoteCollector(
        tmp_path / "trace.jsonl",
        tmp_path / "bin",
        tmp_path / "gvisor.sock",
        tmp_path / "gvisor.lock",
        slots=[("runsc-trace", tmp_path / "x.sock", tmp_path / "x.lock")],
    )

    assert collector.slots is None
    assert collector.endpoint == tmp_path / "gvisor.sock"


@pytest.mark.skipif(not POSIX, reason="needs fcntl locks")
def test_a_pypi_run_takes_the_first_free_slot(tmp_path: Path, pypi_collectors) -> None:
    # Imported by name: the module does not exist on the Windows hosts the checks run on.
    fcntl: Any = importlib.import_module("fcntl")

    slots = [
        ("runsc-trace", tmp_path / "a.sock", tmp_path / "a.lock"),
        ("runsc-trace-slot1", tmp_path / "b.sock", tmp_path / "b.lock"),
    ]
    held = (tmp_path / "a.lock").open("a+b")
    fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        collector = pypi_collectors.GvisorRemoteCollector(
            tmp_path / "trace.jsonl",
            tmp_path / "bin",
            tmp_path / "default.sock",
            tmp_path / "d.lock",
            slots=slots,
        )
        assert collector._acquire_lock(1.0)
        assert collector.runtime == "runsc-trace-slot1"
        assert collector.endpoint == tmp_path / "b.sock"

        busy = pypi_collectors.GvisorRemoteCollector(
            tmp_path / "t2.jsonl",
            tmp_path / "bin",
            tmp_path / "default.sock",
            tmp_path / "d.lock",
            slots=slots,
        )
        assert not busy._acquire_lock(0.2)
        assert "free remote trace slot" in busy.start_error
        collector._release_lock()
    finally:
        held.close()


def test_both_setup_scripts_trace_only_what_the_collectors_read() -> None:
    """Full --strace could fill the sandbox VM's disk once dependencies are installed.

    The setups ask for supplemental, as both runtime READMEs already said they did, and
    the script's own default is supplemental too (the Pod calls it without --mode).
    """

    for script in (
        "modules/dast/runtime/npm/setup.sh",
        "modules/dast/runtime/PyPI/scripts/setup_ubuntu.sh",
    ):
        text = (REPOSITORY_ROOT / script).read_text(encoding="utf-8")
        calls = [
            line
            for line in text.splitlines()
            if "configure_runsc_trace.py" in line and "--session" in line
        ]
        assert calls and all("--mode supplemental" in line for line in calls), script


def test_the_supplemental_calls_are_the_ones_the_collectors_parse() -> None:
    extractor = (
        REPOSITORY_ROOT / "modules/dast/runtime/npm/analysis/extractor/strace.go"
    ).read_text(encoding="utf-8")
    for call in configure_runsc_trace.SUPPLEMENTAL_SYSCALLS.split(","):
        assert call in extractor
