"""Where the analysis runtime lives on the VM, in one place.

A hard-coded ``/home/ubuntu`` in the sync script, the provisioning script, the
pre-flight, the cycle preconditions probe and both executors is fine only while every
analysis VM is a Multipass Ubuntu image created by the same script.

A GCP VM is not that. The login user comes from the image and the SSH configuration --
``ubuntu`` on some images, a name derived from the account on others -- and a runtime
pushed to one home directory while the probe greps another is the quiet version of
this failure: the sync reports success, the probe reports every safety flag absent,
and the cycle refuses to start with a message about capabilities.

So the home is one value, read from the environment, and everything derives from it.

Two layouts, because the VM the runtime came from is not the one it is going to.

``flat`` is what the local Multipass VM has been running since the beginning:

    <home>/dast-npm-fresh          npm runtime
    <home>/dast-pypi-fresh/PyPI    PyPI runtime
    <home>/scripts                 shared scripts

``shared`` mirrors the upstream Dast repository, where the two ecosystems sit under
one parent:

    <home>/dast/npm
    <home>/dast/PyPI
    <home>/dast/scripts
    <home>/dast/dast_common        code both runtimes import

The difference is one of shape, not of what runs. Upstream moved the HTTPS certificate
issuer into ``dast_common``, which both runtimes import. On the shared layout it has
one home beside the two runtimes. The flat layout has no common parent short of the
home directory, so it gets a copy in each runtime tree -- the same treatment the
shared scripts have always had there. The PyPI runtime finds it because its entry
point puts the directory holding ``PyPI/`` on ``sys.path``; the netsim image build
assembles its context from whichever copy is present.

``flat`` stays the default. The local VM keeps working with nothing set, so it remains
available for testing while the cloud VM is built on ``shared``.
"""

from __future__ import annotations

import os

VM_HOME_VARIABLE = "HYENA_DAST_VM_HOME"
VM_LAYOUT_VARIABLE = "HYENA_DAST_VM_LAYOUT"

DEFAULT_VM_HOME = "/home/ubuntu"
FLAT_LAYOUT = "flat"
SHARED_LAYOUT = "shared"
LAYOUTS = (FLAT_LAYOUT, SHARED_LAYOUT)


def vm_home() -> str:
    """The home directory the runtime is synced into, without a trailing slash."""

    return os.environ.get(VM_HOME_VARIABLE, DEFAULT_VM_HOME).rstrip("/") or "/"


def vm_layout() -> str:
    """Which tree shape this VM has. Unset means the layout the local VM already has."""

    choice = os.environ.get(VM_LAYOUT_VARIABLE, FLAT_LAYOUT).strip().casefold()
    if choice not in LAYOUTS:
        raise ValueError(f"{VM_LAYOUT_VARIABLE} must be one of {LAYOUTS}, got {choice!r}")
    return choice


def runtime_parent() -> str:
    """The directory the runtime trees sit under.

    On the flat layout there is no such directory -- the trees are siblings in the
    home -- and the home is returned so callers have something to name. Whether a
    shared build context exists is answered by ``has_shared_parent()``, not by
    comparing paths.
    """

    return f"{vm_home()}/dast" if vm_layout() == SHARED_LAYOUT else vm_home()


def has_shared_parent() -> bool:
    """Whether both runtimes and the shared code live under one directory."""

    return vm_layout() == SHARED_LAYOUT


def npm_root() -> str:
    if vm_layout() == SHARED_LAYOUT:
        return f"{runtime_parent()}/npm"
    return f"{vm_home()}/dast-npm-fresh"


def pypi_root() -> str:
    """The directory holding ``PyPI/``. The runtime itself is one level below."""

    if vm_layout() == SHARED_LAYOUT:
        return runtime_parent()
    return f"{vm_home()}/dast-pypi-fresh"


def common_roots() -> tuple[str, ...]:
    """Every place ``dast_common`` has to exist.

    One on the shared layout. Two on the flat one: beside ``PyPI/`` so the PyPI entry
    point finds it on ``sys.path``, and inside the npm tree so the netsim build can
    reach it without a parent directory the two runtimes do not share.
    """

    if has_shared_parent():
        return (f"{runtime_parent()}/dast_common",)
    return (f"{pypi_root()}/dast_common", f"{npm_root()}/dast_common")


def scripts_roots() -> tuple[str, ...]:
    """Every place the shared scripts have to exist.

    npm's ``run.sh`` resolves ``../scripts`` from its own directory and PyPI's
    ``sandbox.py`` resolves ``parents[3]/scripts`` from ``PyPI/``. On the flat layout
    those are two different directories, so the same files are pushed twice. The
    shared layout has one.
    """

    if has_shared_parent():
        return (f"{runtime_parent()}/scripts",)
    return (f"{vm_home()}/scripts", f"{pypi_root()}/scripts")


def vm_setup_root() -> str:
    """Where the machine-level scripts (``runtime/vm``) live: egress lockdown and the
    encrypted quarantine volume. They configure the VM rather than run an analysis, so
    neither runtime tree is their home."""

    if has_shared_parent():
        return f"{runtime_parent()}/vm"
    return f"{vm_home()}/dast-vm"


def runtime_search_roots() -> tuple[str, str]:
    """Both runtime trees, in the order the probe reports them: npm first."""

    if has_shared_parent():
        return (npm_root(), f"{runtime_parent()}/PyPI")
    return (npm_root(), pypi_root())
