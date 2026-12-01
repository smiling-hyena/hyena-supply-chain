"""One VM home, derived everywhere.

A hard-coded path is only safe while every analysis VM is the same Multipass
image. A cloud VM's login user comes from the image and the SSH configuration, and a
runtime pushed to one home while the probe greps another fails quietly: the sync
reports success, the probe reports every safety flag absent, and the cycle refuses to
start with a message about capabilities.
"""

from __future__ import annotations

import importlib

import pytest
from hyena_dast import vm_layout


def test_the_default_home_is_the_multipass_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(vm_layout.VM_HOME_VARIABLE, raising=False)

    assert vm_layout.vm_home() == "/home/ubuntu"
    assert vm_layout.npm_root() == "/home/ubuntu/dast-npm-fresh"
    assert vm_layout.pypi_root() == "/home/ubuntu/dast-pypi-fresh"


def test_a_different_home_moves_every_runtime_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(vm_layout.VM_HOME_VARIABLE, "/home/analyst")

    assert vm_layout.npm_root() == "/home/analyst/dast-npm-fresh"
    assert vm_layout.pypi_root() == "/home/analyst/dast-pypi-fresh"
    assert vm_layout.runtime_search_roots() == (
        "/home/analyst/dast-npm-fresh",
        "/home/analyst/dast-pypi-fresh",
    )


def test_a_trailing_slash_does_not_produce_a_doubled_separator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(vm_layout.VM_HOME_VARIABLE, "/home/analyst/")

    assert vm_layout.npm_root() == "/home/analyst/dast-npm-fresh"


def test_the_probe_and_the_sync_read_the_same_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """The two ends of the same path have to move together, or nothing lines up."""

    monkeypatch.setenv(vm_layout.VM_HOME_VARIABLE, "/opt/hyena")

    sync = importlib.reload(importlib.import_module("scripts.sync_runtime_to_vm"))
    preconditions = importlib.import_module("hyena_dast.preconditions")

    assert sync.VM_TARGETS["npm"] == ["/opt/hyena/dast-npm-fresh"]
    assert sync.VM_TARGETS["PyPI"] == ["/opt/hyena/dast-pypi-fresh/PyPI"]
    assert preconditions.search_roots() == (
        "/opt/hyena/dast-npm-fresh",
        "/opt/hyena/dast-pypi-fresh",
    )

    # Only the sync script still reads the home at import time, so only it needs
    # reloading. Reloading the preconditions module would rebind its exception classes
    # and leave every other module holding the previous ones -- which it did: the
    # pre-flight gate test then failed depending on test order.
    monkeypatch.delenv(vm_layout.VM_HOME_VARIABLE, raising=False)
    importlib.reload(sync)


def test_the_flat_layout_is_what_the_local_vm_already_has(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset means unchanged. The local VM stays available for testing."""

    monkeypatch.delenv(vm_layout.VM_LAYOUT_VARIABLE, raising=False)
    monkeypatch.delenv(vm_layout.VM_HOME_VARIABLE, raising=False)

    assert vm_layout.vm_layout() == vm_layout.FLAT_LAYOUT
    assert vm_layout.npm_root() == "/home/ubuntu/dast-npm-fresh"
    assert vm_layout.pypi_root() == "/home/ubuntu/dast-pypi-fresh"
    assert vm_layout.has_shared_parent() is False
    # No shared parent, so a copy in each runtime tree, as the scripts have always had.
    assert vm_layout.common_roots() == (
        "/home/ubuntu/dast-pypi-fresh/dast_common",
        "/home/ubuntu/dast-npm-fresh/dast_common",
    )
    # Two homes for one directory, because the two runtimes resolve it differently.
    assert vm_layout.scripts_roots() == (
        "/home/ubuntu/scripts",
        "/home/ubuntu/dast-pypi-fresh/scripts",
    )


def test_the_shared_layout_gives_the_two_runtimes_one_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What upstream's build context assumes, and the flat layout cannot offer.

    Upstream builds the network simulator image with the repository root as context,
    reaching ``npm/sandbox/...`` and ``dast_common/`` in one build. That directory
    only exists on this layout.
    """

    monkeypatch.setenv(vm_layout.VM_LAYOUT_VARIABLE, "shared")
    monkeypatch.delenv(vm_layout.VM_HOME_VARIABLE, raising=False)

    assert vm_layout.runtime_parent() == "/home/ubuntu/dast"
    assert vm_layout.npm_root() == "/home/ubuntu/dast/npm"
    assert vm_layout.pypi_root() == "/home/ubuntu/dast"
    assert vm_layout.common_roots() == ("/home/ubuntu/dast/dast_common",)
    assert vm_layout.scripts_roots() == ("/home/ubuntu/dast/scripts",)
    assert vm_layout.runtime_search_roots() == (
        "/home/ubuntu/dast/npm",
        "/home/ubuntu/dast/PyPI",
    )


def test_the_machine_scripts_have_a_home_on_both_layouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # runtime/vm configures the VM (quarantine volume, egress lockdown); it was never
    # synced, so provisioning had nothing to call.
    monkeypatch.delenv(vm_layout.VM_HOME_VARIABLE, raising=False)
    monkeypatch.delenv(vm_layout.VM_LAYOUT_VARIABLE, raising=False)
    assert vm_layout.vm_setup_root() == "/home/ubuntu/dast-vm"

    monkeypatch.setenv(vm_layout.VM_LAYOUT_VARIABLE, "shared")
    monkeypatch.setenv(vm_layout.VM_HOME_VARIABLE, "/home/hyena")
    assert vm_layout.vm_setup_root() == "/home/hyena/dast/vm"


def test_an_unknown_layout_is_refused_rather_than_guessed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(vm_layout.VM_LAYOUT_VARIABLE, "whatever")

    with pytest.raises(ValueError, match="HYENA_DAST_VM_LAYOUT"):
        vm_layout.npm_root()


def test_the_sync_puts_shared_code_where_each_layout_needs_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both runtimes import dast_common, so every layout has to carry it."""

    monkeypatch.setenv(vm_layout.VM_LAYOUT_VARIABLE, "flat")
    sync = importlib.reload(importlib.import_module("scripts.sync_runtime_to_vm"))
    assert sync.VM_TARGETS["dast_common"] == [
        "/home/ubuntu/dast-pypi-fresh/dast_common",
        "/home/ubuntu/dast-npm-fresh/dast_common",
    ]
    assert sync.VM_TARGETS["npm"] == ["/home/ubuntu/dast-npm-fresh"]

    monkeypatch.setenv(vm_layout.VM_LAYOUT_VARIABLE, "shared")
    sync = importlib.reload(sync)
    assert sync.VM_TARGETS["npm"] == ["/home/ubuntu/dast/npm"]
    assert sync.VM_TARGETS["PyPI"] == ["/home/ubuntu/dast/PyPI"]
    assert sync.VM_TARGETS["scripts"] == ["/home/ubuntu/dast/scripts"]
    assert sync.VM_TARGETS["dast_common"] == ["/home/ubuntu/dast/dast_common"]

    monkeypatch.delenv(vm_layout.VM_LAYOUT_VARIABLE, raising=False)
    importlib.reload(sync)
