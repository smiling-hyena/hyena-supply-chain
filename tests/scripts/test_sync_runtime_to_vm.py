"""The runtime push: which transport it picks and what it puts on the command line.

No VM and no network. Every ``subprocess.run`` is captured, so these cover the shape
of the commands rather than the copy itself.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts import sync_runtime_to_vm as sync


class _Recorder:
    """Stands in for ``subprocess.run`` and remembers every argument list."""

    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.calls: list[list[str]] = []
        self._returncode = returncode
        self._stdout = stdout

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(command))
        return subprocess.CompletedProcess(command, self._returncode, self._stdout, "")


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    recording = _Recorder()
    monkeypatch.setattr(sync.subprocess, "run", recording)
    return recording


def test_multipass_stays_the_default_transport() -> None:
    args = sync.argparse.Namespace(vm="dast-vm", ssh=None, identity_file=None, port=None)

    transport = sync.build_transport(args)

    assert isinstance(transport, sync.MultipassTransport)
    assert transport.target == "dast-vm"


def test_ssh_is_chosen_only_when_it_is_asked_for() -> None:
    args = sync.argparse.Namespace(
        vm="dast-vm", ssh="ubuntu@10.0.0.5", identity_file=Path("key"), port=2222
    )

    transport = sync.build_transport(args)

    assert isinstance(transport, sync.SshTransport)
    assert transport.target == "ubuntu@10.0.0.5"


def test_ssh_and_scp_each_get_their_own_port_flag(recorder: _Recorder) -> None:
    """ssh spells the port ``-p`` and scp spells it ``-P``.

    Passing one tool the flag of the other is not a typo that stops the run: ``scp -p``
    means preserve timestamps, so the copy would go to the default port and look like
    it worked.
    """

    transport = sync.SshTransport(
        destination="ubuntu@10.0.0.5", identity_file=Path("key"), port=2222
    )

    transport.run("true")
    transport.upload(Path("local.sh"), "/home/ubuntu/remote.sh")

    ssh_command, scp_command = recorder.calls
    assert ssh_command[0] == "ssh"
    assert "-p" in ssh_command and "-P" not in ssh_command
    assert ssh_command[ssh_command.index("-p") + 1] == "2222"
    assert scp_command[0] == "scp"
    assert "-P" in scp_command and "-p" not in scp_command
    assert scp_command[scp_command.index("-P") + 1] == "2222"
    assert scp_command[-1] == "ubuntu@10.0.0.5:/home/ubuntu/remote.sh"


def test_the_identity_file_reaches_both_tools(recorder: _Recorder) -> None:
    transport = sync.SshTransport(destination="ubuntu@10.0.0.5", identity_file=Path("key"))

    transport.run("true")
    transport.upload(Path("local.sh"), "/home/ubuntu/remote.sh")

    for command in recorder.calls:
        assert command[command.index("-i") + 1] == "key"


def test_no_option_disables_host_key_checking(recorder: _Recorder) -> None:
    """The far side must not be able to answer as a different machine.

    Turning host key checking off would make the push work on a host that is not the
    analysis VM, which is exactly the failure this copy cannot absorb: it writes the
    runtime that executes malicious packages.
    """

    transport = sync.SshTransport(destination="ubuntu@10.0.0.5")

    transport.run("true")
    transport.upload(Path("local.sh"), "/home/ubuntu/remote.sh")

    joined = " ".join(argument for command in recorder.calls for argument in command)
    assert "StrictHostKeyChecking" not in joined
    assert "UserKnownHostsFile" not in joined


def test_multipass_transport_keeps_its_own_command_shape(recorder: _Recorder) -> None:
    transport = sync.MultipassTransport(vm="dast-vm")

    transport.run("echo hello")
    transport.upload(Path("local.sh"), "/home/ubuntu/remote.sh")

    exec_command, transfer_command = recorder.calls
    assert exec_command[:4] == ["multipass", "exec", "dast-vm", "--"]
    assert exec_command[-1] == "echo hello"
    assert transfer_command[:2] == ["multipass", "transfer"]
    assert transfer_command[-1] == "dast-vm:/home/ubuntu/remote.sh"


def test_an_unreadable_runtime_root_names_the_target_it_failed_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sync.subprocess, "run", _Recorder(returncode=1))
    transport = sync.SshTransport(destination="ubuntu@10.0.0.5")

    with pytest.raises(RuntimeError, match=re.escape("ubuntu@10.0.0.5")):
        sync._remote_files(transport, "/home/ubuntu/dast-npm-fresh")


def test_a_file_lands_beside_its_target_and_is_moved_into_place(
    recorder: _Recorder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The VM is not idle while a sync runs.

    A run that reads a half-written `run.sh` dies on a shell syntax error.
    A rename within one directory is atomic, so a reader sees either the old file or the new one.
    """

    runtime_root = tmp_path / "runtime"
    (runtime_root / "npm").mkdir(parents=True)
    (runtime_root / "npm" / "run.sh").write_text("#!/bin/bash\necho hi\n", encoding="utf-8")
    monkeypatch.setattr(sync, "RUNTIME_ROOT", runtime_root)
    monkeypatch.setattr(sync, "VM_TARGETS", {"npm": ("/home/hyena/dast/npm",)})

    transport = sync.SshTransport(destination="dast-vm", identity_file=None, port=None)
    sync._push(transport, "npm", "run.sh")

    flat = [" ".join(call) for call in recorder.calls]
    staged = "/home/hyena/dast/npm/run.sh.hyena-sync"
    assert any(staged in line and "scp" in line for line in flat), flat
    assert any(f"mv -f {staged} /home/hyena/dast/npm/run.sh" in line for line in flat), flat
    # The move comes after the copy; nothing is written to the live path directly.
    copy_at = next(index for index, line in enumerate(flat) if staged in line and "scp" in line)
    move_at = next(index for index, line in enumerate(flat) if "mv -f" in line)
    assert copy_at < move_at


def test_a_root_that_cannot_be_listed_is_refused_not_read_as_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty remote listing reads as "every file is missing on the VM".

    `cd <root> 2>/dev/null || exit 0` made an absent root, an unreadable one and a wrong
    path all look like an empty one. A drift check can
    answer "N file(s) to push, 0 only on the VM" while the runtime is identical:
    the ssh session's `HOME` can differ from the `vm_home()` default, so neither guessed
    path is readable. Answering "push everything" is
    worse than answering nothing -- the push would write a whole runtime tree into
    whichever directory the wrong root named.
    """

    transport = sync.SshTransport(destination="hyena@hyena-dast")

    for returncode, expected in (
        (sync._ROOT_ABSENT, "no such directory"),
        (sync._ROOT_UNREADABLE, "not readable"),
    ):
        monkeypatch.setattr(sync.subprocess, "run", _Recorder(returncode=returncode))
        with pytest.raises(sync.RemoteRootUnusable, match=expected):
            sync._remote_files(transport, "/home/user/dast/npm")

    # The message has to say what to change, because the cause is an environment
    # variable and not the repository.
    monkeypatch.setattr(sync.subprocess, "run", _Recorder(returncode=sync._ROOT_ABSENT))
    with pytest.raises(sync.RemoteRootUnusable, match=re.escape(sync.VM_HOME_VARIABLE)):
        sync._remote_files(transport, "/home/user/dast/npm")


def test_an_empty_directory_is_still_a_real_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """A readable root with nothing in it is a fresh VM, which `--apply` has to be able
    to seed. Only a root that could not be listed is refused.
    """

    monkeypatch.setattr(sync.subprocess, "run", _Recorder(returncode=0, stdout=""))
    transport = sync.SshTransport(destination="hyena@hyena-dast")

    assert sync._remote_files(transport, "/home/hyena/dast/npm") == {}


def test_the_listing_script_separates_absent_from_unreadable(recorder: _Recorder) -> None:
    """Both tests are in the remote script, not inferred from an empty result."""

    transport = sync.SshTransport(destination="hyena@hyena-dast")
    try:
        sync._remote_files(transport, "/home/hyena/dast/npm")
    except RuntimeError:  # the recorder answers 0, so this should not happen
        raise
    script = recorder.calls[0][-1]

    assert f"exit {sync._ROOT_ABSENT}" in script
    assert f"exit {sync._ROOT_UNREADABLE}" in script
    assert "|| exit 0" not in script


def test_a_missing_local_runtime_tree_is_refused_too(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The mirror of the remote case, and the same misreading.

    An empty local listing makes every file on the VM look like it exists only there:
    "0 file(s) to push, N only on the VM", which says the repository has no runtime
    rather than that the script ran from the wrong place, for example a copy of the
    script outside the checkout, where `REPOSITORY_ROOT` resolves to `/`.
    """

    monkeypatch.setattr(sync, "RUNTIME_ROOT", tmp_path / "not-a-runtime")

    with pytest.raises(sync.LocalRootMissing, match=re.escape("not-a-runtime")):
        sync._local_files("npm")


def test_a_pushed_file_keeps_the_mode_the_vm_gave_it(
    recorder: _Recorder, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Most runtime scripts are in git without an executable bit. A push that replaced
    the VM's executable script with a 644 copy would make every run die on
    `Permission denied`."""

    runtime_root = tmp_path / "runtime"
    (runtime_root / "npm").mkdir(parents=True)
    (runtime_root / "npm" / "run.sh").write_text("#!/bin/bash\necho hi\n", encoding="utf-8")
    monkeypatch.setattr(sync, "RUNTIME_ROOT", runtime_root)
    monkeypatch.setattr(sync, "VM_TARGETS", {"npm": ("/home/hyena/dast/npm",)})

    sync._push(sync.SshTransport(destination="dast-vm"), "npm", "run.sh")

    move = next(" ".join(call) for call in recorder.calls if "mv -f" in " ".join(call))
    staged = "/home/hyena/dast/npm/run.sh.hyena-sync"
    target = "/home/hyena/dast/npm/run.sh"
    assert f"chmod --reference={target} {staged}" in move
    # The mode is settled before the rename, so no reader ever sees the file without it.
    assert move.index("chmod") < move.index("mv -f")


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bash") is None,
    reason="runs the placement command in bash on Linux",
)
def test_the_placement_command_keeps_or_grants_the_executable_bit(tmp_path: Path) -> None:
    existing = tmp_path / "run.sh"
    existing.write_text("old\n")
    existing.chmod(0o775)
    staged = tmp_path / "run.sh.hyena-sync"
    staged.write_text("#!/bin/bash\nnew\n")
    staged.chmod(0o644)
    subprocess.run(["bash", "-c", sync._place_command(str(staged), str(existing))], check=True)
    assert existing.read_text() == "#!/bin/bash\nnew\n"
    assert existing.stat().st_mode & 0o777 == 0o775

    fresh_staged = tmp_path / "new.sh.hyena-sync"
    fresh_staged.write_text("#!/bin/bash\n")
    fresh_staged.chmod(0o644)
    fresh = tmp_path / "new.sh"
    subprocess.run(["bash", "-c", sync._place_command(str(fresh_staged), str(fresh))], check=True)
    assert fresh.stat().st_mode & 0o111

    data_staged = tmp_path / "data.json.hyena-sync"
    data_staged.write_text("{}\n")
    data_staged.chmod(0o644)
    data = tmp_path / "data.json"
    subprocess.run(["bash", "-c", sync._place_command(str(data_staged), str(data))], check=True)
    assert not data.stat().st_mode & 0o111
