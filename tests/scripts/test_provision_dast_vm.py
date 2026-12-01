"""What the provisioning steps run, and what they check for.

No VM. These cover the shell each step hands to the transport.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from hyena_dast.multipass_pypi_executor import (
    DEFAULT_VM_BUILD_BACKEND_CACHE_ROOT,
    DEFAULT_VM_PYTHON,
)

from scripts import provision_dast_vm as provision


def _step(name: str) -> str:
    return dict(provision.STEPS)[name]


def test_every_go_build_puts_the_installed_go_first() -> None:
    # A non-interactive exec never reads ~/.bashrc, where setup.sh adds /usr/local/go.
    # Without the prefix a fresh VM has no `go`, and a VM with the distribution package
    # builds the trace collector with a Go too old for its go.mod.
    for name in ("setup", "go extractor", "trace collector"):
        script = _step(name)
        assert script.startswith("export PATH=/usr/local/go/bin:$PATH"), name
        assert script.index("/usr/local/go/bin") < script.index("cd ")


def test_the_go_prefix_is_not_behind_the_existing_path() -> None:
    # Appending (PATH=$PATH:/usr/local/go/bin) is what setup.sh does, and it is what
    # lets /usr/bin/go win.
    assert not provision.GO_FIRST_ON_PATH.startswith("export PATH=$PATH")


def test_go_builds_use_the_baked_module_cache_offline_when_it_is_there() -> None:
    for name in ("setup", "go extractor", "trace collector"):
        script = _step(name)
        assert f"GOMODCACHE={provision.GO_MODULE_CACHE}" in script, name
        assert "GOPROXY=off" in script, name


def test_provisioning_downloads_nothing() -> None:
    # The offline analysis VM has no outbound network. Pulling base images and installing
    # packages belong to its boot image.
    assert "DAST_BUILD_PULL=0" in _step("sandbox images")
    # setup.sh builds the same images at its end; without the flag it tries
    # to pull and fails the step on the offline cloud VM.
    assert "DAST_BUILD_PULL=0" in _step("setup")
    assert "HYENA_DAST_SKIP_PACKAGES=1" in _step("pypi setup")


def test_the_pypi_runtime_is_provisioned_too() -> None:
    # A new machine's PyPI sinkhole needs the capability to bind its ports.
    names = [name for name, _ in provision.STEPS]

    assert "pypi setup" in names
    assert "scripts/setup_ubuntu.sh" in _step("pypi setup")
    assert _step("pypi setup").startswith(f"cd {provision.PYPI_RUNTIME}")


def test_the_check_covers_what_the_pypi_executor_reads() -> None:
    paths = {artifact.path for artifact in provision.EXPECTED}

    assert DEFAULT_VM_PYTHON in paths
    assert any(path.startswith(DEFAULT_VM_BUILD_BACKEND_CACHE_ROOT) for path in paths)
    assert provision.CAPABILITY_HOOK in paths
    assert provision.CAPABILITY_HOOK_BIN in paths
    # The remote collector PyPI streams gVisor events through.
    assert provision.PYPI_TRACE_COLLECTOR in paths
    setup_script = (
        Path(__file__).resolve().parents[2] / "modules/dast/runtime/PyPI/scripts/setup_ubuntu.sh"
    )
    setup = setup_script.read_text(encoding="utf-8")
    assert f"-o {provision.PYPI_TRACE_COLLECTOR}" in setup


class _Recording:
    """A transport that remembers what it was asked to run and with what input."""

    target = "fixture-vm"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []

    def exec(
        self, script: str, *, timeout: float | None = None, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((script, stdin_text))
        return subprocess.CompletedProcess(script, 0, "created", "")


def test_the_quarantine_key_travels_on_stdin_and_nowhere_else() -> None:
    # The attestation says the key is external and ephemeral. On a command line it
    # would be neither: `ps` on the VM shows arguments to every user.
    transport = _Recording()

    provision.create_quarantine(transport)  # pyright: ignore[reportArgumentType]
    provision.create_quarantine(transport)  # pyright: ignore[reportArgumentType]

    (first_script, first_key), (_, second_key) = transport.calls
    assert first_script.endswith("quarantine-volume.sh create")
    assert first_key is not None and len(first_key.strip()) >= 32
    assert first_key.strip() not in first_script
    # A fresh key every time; nothing is kept to reuse.
    assert first_key != second_key


def test_the_check_covers_the_quarantine_volume() -> None:
    paths = {artifact.path for artifact in provision.EXPECTED}

    assert provision.QUARANTINE_MAPPER in paths


def test_the_login_user_can_drive_docker_before_anything_uses_it() -> None:
    # On the baked image Docker is preinstalled, so setup.sh never grants the group.
    names = [name for name, _ in provision.STEPS]

    assert names[0] == "docker access"
    assert "usermod -aG docker" in _step("docker access")
    assert names.index("docker access") < names.index("sandbox images")


def test_the_npm_sample_directory_is_made_and_checked() -> None:
    # The executor pushes into samples/ without creating it.
    assert f"{provision.NPM_ROOT}/samples" in _step("runtime directories")
    assert f"{provision.NPM_ROOT}/samples" in {artifact.path for artifact in provision.EXPECTED}


def test_both_setup_steps_register_the_same_trace_slot_count() -> None:
    steps = dict(provision.steps(3))

    assert "HYENA_DAST_TRACE_SLOTS=3 ./setup.sh" in steps["setup"]
    assert "HYENA_DAST_SKIP_PACKAGES=1 HYENA_DAST_TRACE_SLOTS=3 bash" in steps["pypi setup"]
    # Nothing else in the sequence changes with the slot count.
    serial = dict(provision.steps(1))
    assert set(steps) == set(serial)
    for name in set(steps) - {"setup", "pypi setup"}:
        assert steps[name] == serial[name]


def test_an_impossible_trace_slot_count_is_refused() -> None:
    for count in (0, 9):
        try:
            provision.steps(count)
        except ValueError:
            continue
        raise AssertionError(f"{count} slots were accepted")


PYPI_SETUP = (
    Path(__file__).resolve().parents[2] / "modules/dast/runtime/PyPI/scripts/setup_ubuntu.sh"
)


def test_the_pypi_setup_does_not_require_the_windows_runtime() -> None:
    """Packages are skipped on the cloud VM, so libvirt may not exist there.

    An unconditional `systemctl enable --now libvirtd` stopped the script before the
    runsc log cleanup, the trace runtime registration and the capabilities.
    """

    text = PYPI_SETUP.read_text(encoding="utf-8")
    assert "systemctl enable --now libvirtd" in text
    enable = text.index("systemctl enable --now libvirtd")
    guard = text.rfind("if systemctl cat libvirtd.service", 0, enable)
    # The enable sits inside that guard: no `fi` closes it before the enable line.
    assert guard != -1 and text.rfind("\nfi", guard, enable) == -1
    assert "usermod -aG docker,libvirt,kvm" not in text
    assert "getent group" in text
