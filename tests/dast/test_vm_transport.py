"""How the executors cross into the analysis VM.

No VM and no network: ``subprocess.run`` is captured, so these cover the shape of the
commands and the choice of transport rather than the copy itself.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
from hyena_dast import vm_transport


class _Recorder:
    def __init__(self, returncode: int = 0) -> None:
        self.calls: list[list[str]] = []
        self._returncode = returncode

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(command))
        return subprocess.CompletedProcess(command, self._returncode, "", "")


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    recording = _Recorder()
    monkeypatch.setattr(vm_transport.subprocess, "run", recording)
    return recording


def test_multipass_stays_the_transport_when_nothing_is_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unset environment keeps the local analysis VM working exactly as before."""

    monkeypatch.delenv(vm_transport.TRANSPORT_VARIABLE, raising=False)

    transport = vm_transport.transport_from_env("dast-vm")

    assert isinstance(transport, vm_transport.MultipassVmTransport)
    assert transport.target == "dast-vm"


def test_ssh_without_a_destination_is_an_error_not_a_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run that quietly went to the local VM is a result nobody can place.

    Which machine executed the package is part of what the run means, so a
    half-configured transport stops rather than silently choosing the other one.
    """

    monkeypatch.setenv(vm_transport.TRANSPORT_VARIABLE, "ssh")
    monkeypatch.delenv(vm_transport.SSH_DESTINATION_VARIABLE, raising=False)

    with pytest.raises(ValueError, match="required"):
        vm_transport.transport_from_env("dast-vm")


def test_an_unknown_transport_name_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(vm_transport.TRANSPORT_VARIABLE, "telnet")

    with pytest.raises(ValueError, match="must be"):
        vm_transport.transport_from_env("dast-vm")


def test_the_ssh_transport_is_built_from_its_own_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(vm_transport.TRANSPORT_VARIABLE, "ssh")
    monkeypatch.setenv(vm_transport.SSH_DESTINATION_VARIABLE, "ubuntu@10.0.0.5")
    monkeypatch.setenv(vm_transport.SSH_IDENTITY_VARIABLE, "/keys/hyena-dast")
    monkeypatch.setenv(vm_transport.SSH_PORT_VARIABLE, "2222")

    transport = vm_transport.transport_from_env("unused")

    assert transport == vm_transport.SshVmTransport(
        destination="ubuntu@10.0.0.5", identity_file=Path("/keys/hyena-dast"), port=2222
    )


def test_a_port_that_is_not_a_number_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(vm_transport.TRANSPORT_VARIABLE, "ssh")
    monkeypatch.setenv(vm_transport.SSH_DESTINATION_VARIABLE, "ubuntu@10.0.0.5")
    monkeypatch.setenv(vm_transport.SSH_PORT_VARIABLE, "not-a-port")

    with pytest.raises(ValueError, match="port"):
        vm_transport.transport_from_env("unused")


def test_ssh_and_scp_each_get_their_own_port_flag(recorder: _Recorder, tmp_path: Path) -> None:
    """ssh spells the port ``-p`` and scp spells it ``-P``.

    Passing one tool the flag of the other does not stop the run: ``scp -p`` means
    preserve timestamps, so the copy would go to the default port and look like it
    worked.
    """

    transport = vm_transport.SshVmTransport(destination="ubuntu@10.0.0.5", port=2222)
    local = tmp_path / "sample.tgz"
    local.write_bytes(b"inert")

    transport.exec("true")
    with pytest.raises(RuntimeError):
        # The fake scp writes nothing, so the missing-result check fires. The command
        # it built is what this asserts on.
        transport.pull_file("/remote/report.json", tmp_path / "report.json")

    ssh_command, scp_command = recorder.calls
    assert ssh_command[0] == "ssh"
    assert "-p" in ssh_command and "-P" not in ssh_command
    assert scp_command[0] == "scp"
    assert "-P" in scp_command and "-p" not in scp_command


def test_no_option_disables_host_key_checking(recorder: _Recorder, tmp_path: Path) -> None:
    """The far side executes malicious packages on our instruction.

    A machine that can answer in its place is not one this should hand a sample to,
    so host key checking is left at the caller's ssh configuration.
    """

    transport = vm_transport.SshVmTransport(destination="ubuntu@10.0.0.5")

    transport.exec("true")

    joined = " ".join(argument for command in recorder.calls for argument in command)
    assert "StrictHostKeyChecking" not in joined
    assert "UserKnownHostsFile" not in joined


def test_a_remote_command_reaches_ssh_as_one_argument(recorder: _Recorder) -> None:
    """The runtime command carries shell syntax of its own; the transport must not
    let the local shell or ssh's word splitting take it apart."""

    transport = vm_transport.SshVmTransport(destination="ubuntu@10.0.0.5")

    transport.exec("cd /home/ubuntu && ./run.sh /samples/x.tgz")

    command = recorder.calls[0]
    assert command[-2] == "-c"
    assert "run.sh" in command[-1]
    assert re.fullmatch(r"'.*'", command[-1]), "the remote script must reach ssh quoted"


def test_a_failed_push_names_the_target_it_could_not_reach(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(vm_transport.subprocess, "run", _Recorder(returncode=1))
    transport = vm_transport.SshVmTransport(destination="ubuntu@10.0.0.5")

    with pytest.raises(RuntimeError, match=re.escape("ubuntu@10.0.0.5")):
        transport.push(tmp_path / "sample.tgz", "/remote/sample.tgz")


def test_multipass_keeps_its_own_command_shape(recorder: _Recorder, tmp_path: Path) -> None:
    transport = vm_transport.MultipassVmTransport(vm_name="dast-vm")

    transport.exec("echo hello")
    transport.push(tmp_path / "sample.tgz", "/remote/sample.tgz")

    exec_command, transfer_command = recorder.calls
    assert exec_command[:4] == ["multipass", "exec", "dast-vm", "--"]
    assert exec_command[-1] == "echo hello"
    assert transfer_command[:2] == ["multipass", "transfer"]
    assert transfer_command[-1] == "dast-vm:/remote/sample.tgz"
