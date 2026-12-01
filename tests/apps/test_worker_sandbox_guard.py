"""The guard that notices a sandbox VM replaced under a running Pod."""

from __future__ import annotations

import subprocess
from pathlib import Path

from hyena_worker import sandbox_guard


def _answering(boot_id: str | None):  # type: ignore[no-untyped-def]
    def run(command, **_kwargs):  # type: ignore[no-untyped-def]
        assert command[0] == "ssh" and command[-1] == sandbox_guard.BOOT_ID_COMMAND
        if boot_id is None:
            return subprocess.CompletedProcess(command, 255, "", "Connection timed out")
        return subprocess.CompletedProcess(command, 0, boot_id + "\n", "")

    return run


def test_the_same_machine_is_left_alone(tmp_path: Path) -> None:
    identity = tmp_path / "boot-id"
    identity.write_text("aaaa\n", encoding="utf-8")

    assert sandbox_guard.check(identity, "hyena@hyena-dast", _answering("aaaa")) == 0


def test_a_replaced_machine_asks_for_the_restart_that_resyncs_it(tmp_path: Path) -> None:
    """A replaced machine is recreated from the image and keeps analysing on
    the older runtime. A new boot id is a new machine (or a reboot): restart and attest."""

    identity = tmp_path / "boot-id"
    identity.write_text("aaaa\n", encoding="utf-8")

    code = sandbox_guard.check(identity, "hyena@hyena-dast", _answering("bbbb"))

    assert code == sandbox_guard.HALTED_EXIT_CODE
    # The record is the start's to write, after it has synchronised the new machine.
    assert identity.read_text(encoding="utf-8").strip() == "aaaa"


def test_an_unreachable_machine_is_left_to_the_workers(tmp_path: Path) -> None:
    identity = tmp_path / "boot-id"
    identity.write_text("aaaa\n", encoding="utf-8")

    assert sandbox_guard.check(identity, "hyena@hyena-dast", _answering(None)) == 0


def test_a_start_that_could_not_record_is_adopted(tmp_path: Path) -> None:
    identity = tmp_path / "boot-id"

    assert sandbox_guard.check(identity, "hyena@hyena-dast", _answering("cccc")) == 0
    assert identity.read_text(encoding="utf-8").strip() == "cccc"
